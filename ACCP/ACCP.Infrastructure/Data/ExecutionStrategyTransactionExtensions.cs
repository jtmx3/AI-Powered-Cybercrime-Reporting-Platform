using System.Data;
using ACCP.Domain.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage;

namespace ACCP.Infrastructure.Data;

public readonly record struct TransactionOutcome<TResult>(
    bool ShouldCommit,
    TResult Result)
{
    public static TransactionOutcome<TResult> Commit(TResult result) =>
        new(true, result);

    public static TransactionOutcome<TResult> Rollback(TResult result) =>
        new(false, result);
}

/// <summary>
/// Helpers for running manual EF Core transactions inside the configured
/// <see cref="IExecutionStrategy"/> (required by SQL Server EnableRetryOnFailure)
/// with clean ChangeTracker resets on retry/rollback and commit-indeterminate verification.
/// </summary>
public static class ExecutionStrategyTransactionExtensions
{
    private const int MaxAuditOriginalCorrelationLength = 31;
    private const int TraceSuffixLength = 11;

    /// <summary>
    /// Generates a unique correlation key (at most 31 chars, fitting within
    /// <see cref="Security.AuditHashChain"/>'s original-correlation suffix limit).
    /// When <paramref name="requestTraceId"/> is provided, preserves a sanitized tail
    /// of the HTTP trace identifier alongside a 64-bit random operation token.
    /// </summary>
    public static string NewOperationCorrelationKey(string? requestTraceId = null)
    {
        var cleanTrace = SanitizeTraceId(requestTraceId);
        if (string.IsNullOrEmpty(cleanTrace))
        {
            return string.Concat("tx:", Guid.NewGuid().ToString("N").AsSpan(0, 24));
        }

        var traceSegment = cleanTrace.Length <= TraceSuffixLength
            ? cleanTrace
            : cleanTrace[^TraceSuffixLength..];

        // "tx:" (3) + 16 hex chars (64-bit token) + ":" (1) + <=11 trace chars <= 31 chars.
        var key = string.Concat("tx:", Guid.NewGuid().ToString("N").AsSpan(0, 16), ":", traceSegment);
        return key.Length <= MaxAuditOriginalCorrelationLength
            ? key
            : key[..MaxAuditOriginalCorrelationLength];
    }

    /// <summary>
    /// Checks whether an audit log written with <paramref name="operationKey"/>
    /// was already committed (matching both unsealed and HMAC-sealed CorrelationId formats).
    /// </summary>
    public static Task<bool> HasCommittedAuditAsync(
        this AccpDbContext db,
        AuditAction action,
        Guid entityId,
        string operationKey,
        CancellationToken cancellationToken = default)
    {
        var sealedSuffix = "|" + operationKey;
        return db.AuditLogs
            .AsNoTracking()
            .AnyAsync(
                entry =>
                    entry.Action == action &&
                    entry.EntityId == entityId &&
                    entry.CorrelationId != null &&
                    (entry.CorrelationId == operationKey ||
                     entry.CorrelationId.EndsWith(sealedSuffix)),
                cancellationToken);
    }

    public static Task<TResult> ExecuteInRetryableTransactionAsync<TResult>(
        this AccpDbContext db,
        IsolationLevel? isolationLevel,
        Func<CancellationToken, Task<TransactionOutcome<TResult>>> operation,
        Func<CancellationToken, Task<ExecutionResult<TResult>>> verifySucceeded,
        bool clearChangeTrackerBeforeAttempt = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(verifySucceeded);

        var strategy = db.Database.CreateExecutionStrategy();
        var attempt = 0;

        return strategy.ExecuteAsync<object?, TResult>(
            state: null,
            operation: async (context, _, ct) =>
            {
                if (clearChangeTrackerBeforeAttempt || attempt > 0)
                {
                    context.ChangeTracker.Clear();
                }

                Dictionary<object, TrackedEntrySnapshot>? preAttemptSnapshot = null;
                if (!clearChangeTrackerBeforeAttempt && attempt == 0)
                {
                    preAttemptSnapshot = CaptureChangeTrackerSnapshot(context);
                }

                attempt++;

                await using var transaction = isolationLevel.HasValue
                    ? await context.Database.BeginTransactionAsync(isolationLevel.Value, ct)
                    : await context.Database.BeginTransactionAsync(ct);

                try
                {
                    var outcome = await operation(ct);
                    if (outcome.ShouldCommit)
                    {
                        await transaction.CommitAsync(ct);
                    }
                    else
                    {
                        await transaction.RollbackAsync(CancellationToken.None);
                        if (preAttemptSnapshot is not null)
                        {
                            RevertRolledBackChanges(context, preAttemptSnapshot);
                        }
                        else
                        {
                            context.ChangeTracker.Clear();
                        }
                    }

                    return outcome.Result;
                }
                catch
                {
                    try
                    {
                        await transaction.RollbackAsync(CancellationToken.None);
                    }
                    catch
                    {
                        // Connection may already be closed after a transient failure.
                    }

                    context.ChangeTracker.Clear();
                    throw;
                }
            },
            verifySucceeded: async (context, _, ct) =>
            {
                context.ChangeTracker.Clear();
                return await verifySucceeded(ct);
            },
            cancellationToken: cancellationToken);
    }

    private static string? SanitizeTraceId(string? traceId)
    {
        if (string.IsNullOrWhiteSpace(traceId))
        {
            return null;
        }

        Span<char> buffer = stackalloc char[Math.Min(traceId.Length, 128)];
        var count = 0;
        foreach (var ch in traceId.Trim())
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                continue;
            }

            buffer[count++] = ch == '|' ? '_' : ch;
            if (count == buffer.Length)
            {
                break;
            }
        }

        return count == 0 ? null : new string(buffer[..count]);
    }

    private static Dictionary<object, TrackedEntrySnapshot> CaptureChangeTrackerSnapshot(
        DbContext context)
    {
        context.ChangeTracker.DetectChanges();
        var snapshot = new Dictionary<object, TrackedEntrySnapshot>(ReferenceEqualityComparer.Instance);
        foreach (var entry in context.ChangeTracker.Entries())
        {
            snapshot[entry.Entity] = new TrackedEntrySnapshot(
                entry.State,
                entry.CurrentValues.Clone(),
                entry.State == EntityState.Added ? null : entry.OriginalValues.Clone());
        }

        return snapshot;
    }

    private static void RevertRolledBackChanges(
        DbContext context,
        Dictionary<object, TrackedEntrySnapshot> preAttemptSnapshot)
    {
        context.ChangeTracker.DetectChanges();
        foreach (var entry in context.ChangeTracker.Entries().ToList())
        {
            if (!preAttemptSnapshot.TryGetValue(entry.Entity, out var prior))
            {
                // Detach any entity newly loaded or staged during the rolled-back attempt
                // so a subsequent SaveChanges outside the transaction cannot persist it.
                entry.State = EntityState.Detached;
                continue;
            }

            if (entry.State is EntityState.Added or EntityState.Modified or EntityState.Deleted)
            {
                entry.CurrentValues.SetValues(prior.CurrentValues);
                if (prior.OriginalValues is not null)
                {
                    entry.OriginalValues.SetValues(prior.OriginalValues);
                }

                entry.State = prior.State;
            }
        }
    }

    private sealed record TrackedEntrySnapshot(
        EntityState State,
        PropertyValues CurrentValues,
        PropertyValues? OriginalValues);
}
