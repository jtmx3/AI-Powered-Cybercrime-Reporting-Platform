using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;

namespace ACCP.Application.Chat;

public interface IStaffIntakeHistoryService
{
    Task<StaffIntakeHistory?> GetForCaseAsync(
        Guid caseId,
        CancellationToken cancellationToken = default);
}

public sealed record StaffIntakeHistory(
    Guid ConversationId,
    DateTime ConsentAtUtc,
    CaseRiskAssessment? Assessment,
    IReadOnlyList<StaffIntakeMessage> Messages,
    StaffDetailedIntakeReport? DetailedReport = null);

public sealed record StaffDetailedIntakeReport(
    string CaseNumber,
    string Title,
    string IncidentType,
    SeverityLevel SeverityLevel,
    IntakeConversationStatus ConversationStatus,
    string ExecutiveSummary,
    IReadOnlyList<string> Platforms,
    string? DemandedAmount,
    string? TransferredAmount,
    string? AdditionalDemandedAmount,
    bool? HasPaidMoney,
    bool IsImmediatePhysicalDanger,
    bool IsMinor,
    int? ReporterAge,
    bool? IsThreatOngoing,
    bool? IsInSafePlace,
    bool HasIntimateImageMention,
    bool IsAiModifiedImage,
    bool HasSensitiveMediaWithheld,
    bool HasSharedOtp,
    bool HasBankAccountFrozen,
    bool MentionsCredentialRequest,
    bool? HasSavedEvidence,
    int CopiedEvidenceCount,
    int IntakeMessageCount,
    IReadOnlyList<string> OfficerGuidanceNotes);

public sealed record StaffIntakeMessage(
    long SequenceNumber,
    IntakeChatRole Role,
    string Content,
    DateTime CreatedAtUtc);
