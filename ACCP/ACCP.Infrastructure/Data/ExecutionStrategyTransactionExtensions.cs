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

            // Capture EVERY reference and collection navigation — including those populated via
            // relationship fixup from separate queries where IsLoaded remains false.
            var references = new Dictionary<string, ReferenceSnapshot>(StringComparer.Ordinal);
            foreach (var reference in entry.References)
            {
                references[reference.Metadata.Name] = new ReferenceSnapshot(
                    reference.CurrentValue,
                    reference.IsLoaded);
            }

            var collections = new Dictionary<string, CollectionSnapshot>(StringComparer.Ordinal);
            foreach (var collection in entry.Collections)
            {
                List<object>? items = null;
                var isOrdered = false;
                if (collection.CurrentValue is not null)
                {
                    isOrdered = IsOrderedCollection(collection.CurrentValue);
                    items = [];
                    foreach (var item in collection.CurrentValue)
                    {
                        if (item is not null)
                        {
                            items.Add(item);
                        }
                    }
                }

                collections[collection.Metadata.Name] = new CollectionSnapshot(
                    items,
                    isOrdered,
                    collection.IsLoaded);
            }

            snapshot[entry.Entity] = new TrackedEntrySnapshot(
                entry.State,
                entry.CurrentValues.Clone(),
                entry.State == EntityState.Added ? null : entry.OriginalValues.Clone(),
                modifiedProperties,
                references,
                collections);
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
                        SetClrMember(reference.Metadata, entity, null);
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

            // 3) Detach all pre-attempt entities so any stale OriginalValues or internal
            //    relationship snapshots produced by an in-transaction SaveChanges are wiped.
            foreach (var (entity, _) in preAttemptSnapshot)
            {
                var entry = context.Entry(entity);
                if (entry.State != EntityState.Detached)
                {
                    entry.State = EntityState.Detached;
                }
            }

            // 4) While detached, restore exact CLR scalar properties, references, and collections
            //    (including navigations populated via relationship fixup with IsLoaded == false,
            //    and exact element order for ordered collections like List<T>).
            foreach (var (entity, prior) in preAttemptSnapshot)
            {
                var entry = context.Entry(entity);

                foreach (var property in entry.Properties)
                {
                    if (!property.Metadata.IsShadowProperty())
                    {
                        SetClrMember(
                            property.Metadata,
                            entity,
                            prior.CurrentValues[property.Metadata.Name]);
                    }
                }

                foreach (var reference in entry.References)
                {
                    if (prior.References.TryGetValue(reference.Metadata.Name, out var priorRef))
                    {
                        SetClrMember(reference.Metadata, entity, priorRef.Target);
                    }
                }

                foreach (var collection in entry.Collections)
                {
                    if (!prior.Collections.TryGetValue(collection.Metadata.Name, out var priorCol))
                    {
                        continue;
                    }

                    if (priorCol.Items is null)
                    {
                        SetClrMember(collection.Metadata, entity, null);
                        continue;
                    }

                    var accessor = collection.Metadata.GetCollectionAccessor();
                    if (accessor is null)
                    {
                        continue;
                    }

                    var currentCollection = collection.CurrentValue;
                    if (currentCollection is null)
                    {
                        currentCollection = accessor.GetOrCreate(entity, forMaterialization: false) as System.Collections.IEnumerable;
                    }

                    if (priorCol.IsOrdered)
                    {
                        RestoreOrderedCollection(entity, currentCollection, priorCol.Items, accessor);
                    }
                    else
                    {
                        RestoreUnorderedCollection(entity, currentCollection, priorCol.Items, accessor);
                    }
                }
            }

            // 5) Re-attach pre-attempt entities (non-Added first, then Added) so EF Core builds
            //    fresh internal relationship snapshots matching the restored pre-attempt graph.
            foreach (var (entity, prior) in preAttemptSnapshot)
            {
                if (prior.State != EntityState.Added)
                {
                    context.Entry(entity).State = EntityState.Unchanged;
                }
            }

            foreach (var (entity, prior) in preAttemptSnapshot)
            {
                if (prior.State == EntityState.Added)
                {
                    context.Entry(entity).State = EntityState.Added;
                }
            }

            // 6) Re-apply exact CurrentValues (including shadow properties), OriginalValues,
            //    EntityState, IsModified flags, and navigation IsLoaded flags.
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

                foreach (var reference in entry.References)
                {
                    if (prior.References.TryGetValue(reference.Metadata.Name, out var priorRef))
                    {
                        reference.IsLoaded = priorRef.IsLoaded;
                    }
                }

                foreach (var collection in entry.Collections)
                {
                    if (prior.Collections.TryGetValue(collection.Metadata.Name, out var priorCol))
                    {
                        collection.IsLoaded = priorCol.IsLoaded;
                    }
                }
            }
        }
        finally
        {
            context.ChangeTracker.AutoDetectChangesEnabled = previousAutoDetect;
        }
    }

    private static bool IsOrderedCollection(object collection) =>
        collection is System.Collections.IList ||
        collection.GetType().GetInterfaces().Any(i =>
            i.IsGenericType && i.GetGenericTypeDefinition() == typeof(IList<>));

    private static void RestoreOrderedCollection(
        object entity,
        System.Collections.IEnumerable? currentCollection,
        List<object> priorOrder,
        Microsoft.EntityFrameworkCore.Metadata.IClrCollectionAccessor accessor)
    {
        if (currentCollection is null)
        {
            return;
        }

        var currentList = new List<object>();
        foreach (var item in currentCollection)
        {
            if (item is not null)
            {
                currentList.Add(item);
            }
        }

        var matchesOrder = currentList.Count == priorOrder.Count;
        if (matchesOrder)
        {
            for (var i = 0; i < currentList.Count; i++)
            {
                if (!ReferenceEquals(currentList[i], priorOrder[i]))
                {
                    matchesOrder = false;
                    break;
                }
            }
        }

        if (matchesOrder)
        {
            return;
        }

        if (currentCollection is System.Collections.IList nonGenericList && !nonGenericList.IsFixedSize)
        {
            nonGenericList.Clear();
            foreach (var item in priorOrder)
            {
                nonGenericList.Add(item);
            }

            return;
        }

        foreach (var existing in currentList)
        {
            accessor.Remove(entity, existing);
        }

        foreach (var item in priorOrder)
        {
            accessor.Add(entity, item, forMaterialization: false);
        }
    }

    private static void RestoreUnorderedCollection(
        object entity,
        System.Collections.IEnumerable? currentCollection,
        List<object> priorItems,
        Microsoft.EntityFrameworkCore.Metadata.IClrCollectionAccessor accessor)
    {
        var priorSet = new HashSet<object>(priorItems, ReferenceEqualityComparer.Instance);
        var currentItems = new HashSet<object>(ReferenceEqualityComparer.Instance);
        var extras = new List<object>();

        if (currentCollection is not null)
        {
            foreach (var item in currentCollection)
            {
                if (item is null)
                {
                    continue;
                }

                currentItems.Add(item);
                if (!priorSet.Contains(item))
                {
                    extras.Add(item);
                }
            }
        }

        foreach (var extra in extras)
        {
            accessor.Remove(entity, extra);
        }

        foreach (var missing in priorSet)
        {
            if (!currentItems.Contains(missing))
            {
                accessor.Add(entity, missing, forMaterialization: false);
            }
        }
    }

    private static void SetClrMember(
        Microsoft.EntityFrameworkCore.Metadata.IReadOnlyPropertyBase metadata,
        object entity,
        object? value)
    {
        if (metadata.PropertyInfo is { CanWrite: true } propertyInfo)
        {
            propertyInfo.SetValue(entity, value);
        }
        else if (metadata.FieldInfo is { } fieldInfo)
        {
            fieldInfo.SetValue(entity, value);
        }
    }

    private readonly record struct ReferenceSnapshot(object? Target, bool IsLoaded);

    private readonly record struct CollectionSnapshot(List<object>? Items, bool IsOrdered, bool IsLoaded);

    private sealed record TrackedEntrySnapshot(
        EntityState State,
        PropertyValues CurrentValues,
        PropertyValues? OriginalValues,
        HashSet<string> ModifiedProperties,
        Dictionary<string, ReferenceSnapshot> References,
        Dictionary<string, CollectionSnapshot> Collections);
}
