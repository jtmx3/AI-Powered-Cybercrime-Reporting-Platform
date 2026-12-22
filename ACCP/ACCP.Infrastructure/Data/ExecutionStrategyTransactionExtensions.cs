using System.Data;
using ACCP.Domain.Enums;
using Microsoft.EntityFrameworkCore;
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
/// with clean ChangeTracker resets on retry and commit-indeterminate verification.
/// </summary>
public static class ExecutionStrategyTransactionExtensions
{
    /// <summary>
    /// Generates a 27-character unique correlation key that fits within
    /// <see cref="Security.AuditHashChain"/>'s 31-character original-correlation suffix limit.
    /// </summary>
    public static string NewOperationCorrelationKey() =>
        string.Concat("tx:", Guid.NewGuid().ToString("N").AsSpan(0, 24));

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
                        if (clearChangeTrackerBeforeAttempt)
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
}
