using System;
using System.Threading;
using System.Threading.Tasks;

namespace ACCP.Application.Chat;

public interface IIntakeFormalReportService
{
    Task<IntakeFormalReportDraft?> GetRequestedDraftAsync(
        Guid conversationId,
        CancellationToken cancellationToken = default);

    Task<IntakeFormalReportInfo> SubmitAsync(
        Guid conversationId,
        Guid? assessmentId,
        bool consent,
        CancellationToken cancellationToken = default);
}

public sealed record IntakeFormalReportDraft(
    string Title,
    string Summary,
    string IncidentType);

public sealed record IntakeFormalReportInfo(
    Guid ConversationId,
    Guid CaseId,
    string CaseNumber,
    Guid? AssessmentId,
    DateTime ConsentAtUtc,
    bool AlreadySubmitted);
