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
            var modifiedProperties = entry.Properties
                .Where(property => property.IsModified)
                .Select(property => property.Metadata.Name)
                .ToHashSet(StringComparer.Ordinal);

            var loadedReferences = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var reference in entry.References)
            {
                if (reference.IsLoaded)
                {
                    loadedReferences[reference.Metadata.Name] = reference.CurrentValue;
                }
            }

            var loadedCollections = new Dictionary<string, HashSet<object>>(StringComparer.Ordinal);
            foreach (var collection in entry.Collections)
            {
                if (collection.IsLoaded && collection.CurrentValue is not null)
                {
                    var items = new HashSet<object>(ReferenceEqualityComparer.Instance);
                    foreach (var item in collection.CurrentValue)
                    {
                        if (item is not null)
                        {
                            items.Add(item);
                        }
                    }

                    loadedCollections[collection.Metadata.Name] = items;
                }
            }

            snapshot[entry.Entity] = new TrackedEntrySnapshot(
                entry.State,
                entry.CurrentValues.Clone(),
                entry.State == EntityState.Added ? null : entry.OriginalValues.Clone(),
                modifiedProperties,
                loadedReferences,
                loadedCollections);
        }

        return snapshot;
    }

    private static void RevertRolledBackChanges(
        DbContext context,
        Dictionary<object, TrackedEntrySnapshot> preAttemptSnapshot)
    {
        context.ChangeTracker.DetectChanges();

        var previousAutoDetect = context.ChangeTracker.AutoDetectChangesEnabled;
        context.ChangeTracker.AutoDetectChangesEnabled = false;
        try
        {
            var newlyTrackedEntries = context.ChangeTracker.Entries()
                .Where(entry => !preAttemptSnapshot.ContainsKey(entry.Entity))
                .ToList();

            var newlyTracked = new HashSet<object>(
                newlyTrackedEntries.Select(entry => entry.Entity),
                ReferenceEqualityComparer.Instance);

            // 1) Strip newly tracked entities from pre-attempt navigations BEFORE detaching them
            //    so EF Core fixup cannot re-track or cascade-delete them.
            foreach (var (entity, _) in preAttemptSnapshot)
            {
                var entry = context.Entry(entity);

                foreach (var reference in entry.References)
                {
                    if (reference.CurrentValue is not null && newlyTracked.Contains(reference.CurrentValue))
                    {
                        reference.CurrentValue = null;
                    }
                }

                foreach (var collection in entry.Collections)
                {
                    if (collection.CurrentValue is null)
                    {
                        continue;
                    }

                    var toRemove = new List<object>();
                    foreach (var item in collection.CurrentValue)
                    {
                        if (item is not null && newlyTracked.Contains(item))
                        {
                            toRemove.Add(item);
                        }
                    }

                    if (toRemove.Count > 0)
                    {
                        var accessor = collection.Metadata.GetCollectionAccessor();
                        foreach (var item in toRemove)
                        {
                            accessor?.Remove(entity, item);
                        }
                    }
                }
            }

            // 2) Detach every entity newly loaded or staged during the rolled-back attempt,
            //    even if SaveChanges inside the transaction moved it from Added to Unchanged.
            foreach (var entry in newlyTrackedEntries)
            {
                entry.State = EntityState.Detached;
            }

            // 3) Restore every pre-attempt tracked entity unconditionally — including entities
            //    whose SaveChanges inside the transaction transitioned them to Unchanged or Detached.
            foreach (var (entity, prior) in preAttemptSnapshot)
            {
                var entry = context.Entry(entity);

                if (prior.State == EntityState.Added)
                {
                    entry.CurrentValues.SetValues(prior.CurrentValues);
                    entry.State = EntityState.Added;
                }
                else
                {
                    entry.CurrentValues.SetValues(prior.CurrentValues);
                    if (entry.State == EntityState.Detached)
                    {
                        entry.State = EntityState.Unchanged;
                    }

                    if (prior.OriginalValues is not null)
                    {
                        entry.OriginalValues.SetValues(prior.OriginalValues);
                    }

                    entry.CurrentValues.SetValues(prior.CurrentValues);
                    entry.State = prior.State;

                    if (prior.State == EntityState.Modified)
                    {
                        foreach (var property in entry.Properties)
                        {
                            property.IsModified = prior.ModifiedProperties.Contains(property.Metadata.Name);
                        }
                    }
                }
            }

            // 4) Restore pre-attempt reference and collection relationships (including re-adding
            //    existing items removed or re-parented inside the rolled-back transaction),
            //    then re-enforce the exact pre-attempt EntityState and IsModified flags.
            foreach (var (entity, prior) in preAttemptSnapshot)
            {
                var entry = context.Entry(entity);

                foreach (var reference in entry.References)
                {
                    if (prior.LoadedReferences.TryGetValue(reference.Metadata.Name, out var priorTarget) &&
                        !ReferenceEquals(reference.CurrentValue, priorTarget))
                    {
                        reference.CurrentValue = priorTarget;
                    }
                }

                foreach (var collection in entry.Collections)
                {
                    if (!prior.LoadedCollections.TryGetValue(collection.Metadata.Name, out var priorItems) ||
                        collection.CurrentValue is null)
                    {
                        continue;
                    }

                    var currentItems = new HashSet<object>(ReferenceEqualityComparer.Instance);
                    var extras = new List<object>();
                    foreach (var item in collection.CurrentValue)
                    {
                        if (item is null)
                        {
                            continue;
                        }

                        currentItems.Add(item);
                        if (!priorItems.Contains(item))
                        {
                            extras.Add(item);
                        }
                    }

                    var accessor = collection.Metadata.GetCollectionAccessor();
                    if (accessor is null)
                    {
                        continue;
                    }

                    foreach (var extra in extras)
                    {
                        accessor.Remove(entity, extra);
                    }

                    foreach (var missing in priorItems)
                    {
                        if (!currentItems.Contains(missing))
                        {
                            accessor.Add(entity, missing, forMaterialization: false);
                        }
                    }
                }

                entry.State = prior.State;
                if (prior.State == EntityState.Modified)
                {
                    foreach (var property in entry.Properties)
                    {
                        property.IsModified = prior.ModifiedProperties.Contains(property.Metadata.Name);
                    }
                }
            }
        }
        finally
        {
            context.ChangeTracker.AutoDetectChangesEnabled = previousAutoDetect;
        }
    }

    private sealed record TrackedEntrySnapshot(
        EntityState State,
        PropertyValues CurrentValues,
        PropertyValues? OriginalValues,
        HashSet<string> ModifiedProperties,
        Dictionary<string, object?> LoadedReferences,
        Dictionary<string, HashSet<object>> LoadedCollections);
}
