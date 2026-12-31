using System.Threading.Channels;
using ACCP.Application.Security;
using ACCP.Web.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ACCP.Web.Services;

public sealed record PasswordResetEmailWorkItem(string RecipientEmail, Uri ResetLink);

public interface IPasswordResetEmailQueue
{
    ValueTask EnqueueAsync(
        string recipientEmail,
        Uri resetLink,
        CancellationToken cancellationToken = default);

    IAsyncEnumerable<PasswordResetEmailWorkItem> ReadAllAsync(
        CancellationToken cancellationToken);
}

/// <summary>
/// Bounded asynchronous queue decoupling password-reset HTTP responses from live SMTP
/// TLS handshake latency to eliminate account-enumeration timing oracles (M-10).
/// </summary>
public sealed class PasswordResetEmailQueue : IPasswordResetEmailQueue
{
    private readonly Channel<PasswordResetEmailWorkItem> _channel;
    private readonly ILogger<PasswordResetEmailQueue>? _logger;

    [ActivatorUtilitiesConstructor]
    public PasswordResetEmailQueue(ILogger<PasswordResetEmailQueue> logger)
        : this(256, logger)
    {
    }

    public PasswordResetEmailQueue(
        int capacity = 256,
        ILogger<PasswordResetEmailQueue>? logger = null)
    {
        if (capacity is < 1 or > 10_000)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity));
        }

        _logger = logger;
        // NEW-L-02: DropWrite ensures ForgotPassword HTTP threads never stall waiting on a saturated
        // queue during a prolonged SMTP outage (eliminating backpressure timing variance & thread starvation).
        _channel = Channel.CreateBounded<PasswordResetEmailWorkItem>(
            new BoundedChannelOptions(capacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropWrite
            });
    }

    public ValueTask EnqueueAsync(
        string recipientEmail,
        Uri resetLink,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(recipientEmail);
        ArgumentNullException.ThrowIfNull(resetLink);
        cancellationToken.ThrowIfCancellationRequested();

        if (!_channel.Writer.TryWrite(new PasswordResetEmailWorkItem(recipientEmail, resetLink)))
        {
            // Log only saturation telemetry; never log recipient email, token, or reset link.
            _logger?.LogWarning(
                new EventId(4712, "PasswordRecoveryQueueSaturated"),
                "Password-reset background email queue is saturated; dropped excess delivery item without blocking HTTP request.");
        }

        return ValueTask.CompletedTask;
    }

    public IAsyncEnumerable<PasswordResetEmailWorkItem> ReadAllAsync(
        CancellationToken cancellationToken) =>
        _channel.Reader.ReadAllAsync(cancellationToken);
}

/// <summary>
/// Non-blocking <see cref="IPasswordResetEmailSender"/> adapter that enqueues deliveries
/// onto <see cref="IPasswordResetEmailQueue"/> so ForgotPassword returns in near-constant time.
/// </summary>
public sealed class QueuedPasswordResetEmailSender : IPasswordResetEmailSender
{
    private readonly IPasswordResetEmailQueue _queue;

    public QueuedPasswordResetEmailSender(IPasswordResetEmailQueue queue)
    {
        _queue = queue ?? throw new ArgumentNullException(nameof(queue));
    }

    public async Task SendPasswordResetLinkAsync(
        string recipientEmail,
        Uri resetLink,
        CancellationToken cancellationToken = default)
    {
        await _queue.EnqueueAsync(recipientEmail, resetLink, cancellationToken);
    }
}

/// <summary>
/// Background worker dispatching queued password-reset emails via SMTP without exposing
/// recipient addresses, reset tokens, or URLs in logs.
/// </summary>
public sealed class PasswordResetEmailBackgroundService : BackgroundService
{
    private readonly IPasswordResetEmailQueue _queue;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<PasswordResetEmailBackgroundService> _logger;
    private readonly Func<IServiceProvider, IPasswordResetEmailSender> _senderResolver;

    public PasswordResetEmailBackgroundService(
        IPasswordResetEmailQueue queue,
        IServiceScopeFactory scopeFactory,
        ILogger<PasswordResetEmailBackgroundService> logger,
        Func<IServiceProvider, IPasswordResetEmailSender>? senderResolver = null)
    {
        _queue = queue ?? throw new ArgumentNullException(nameof(queue));
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _senderResolver = senderResolver
            ?? (sp => sp.GetRequiredService<SmtpPasswordResetEmailSender>());
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var item in _queue.ReadAllAsync(stoppingToken))
        {
            try
            {
                await using var scope = _scopeFactory.CreateAsyncScope();
                var sender = _senderResolver(scope.ServiceProvider);
                await sender.SendPasswordResetLinkAsync(
                    item.RecipientEmail,
                    item.ResetLink,
                    stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                // Log only the exception category; never log recipient emails, tokens, or reset links.
                _logger.LogWarning(
                    new EventId(4711, "PasswordRecoveryBackgroundDeliveryFailed"),
                    "Queued password-reset email delivery failed. Failure category: {FailureCategory}.",
                    exception.GetType().Name);
            }
        }
    }
}
