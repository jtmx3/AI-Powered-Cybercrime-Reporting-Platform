using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace ACCP.Web.Security;

/// <summary>
/// Evaluates whether an authorized <c>Results.File(..., enableRangeProcessing: true)</c>
/// response (without ETag/LastModified validators) will actually deliver content bytes
/// (<c>200 OK</c> or <c>206 Partial Content</c>) versus delivering no content
/// (<c>416 Range Not Satisfiable</c> or <c>HEAD</c>), so view auditing cannot be bypassed
/// with non-zero <c>Range</c> headers and never logs failed range requests as successful views.
/// </summary>
public static class FileDownloadRangeAudit
{
    public readonly record struct Evaluation(
        bool ShouldWriteViewAudit,
        bool IsPartialRange,
        long? RangeStart,
        long? RangeEnd);

    public static Evaluation Evaluate(HttpRequest request, long contentLength)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (HttpMethods.IsHead(request.Method) || contentLength <= 0)
        {
            return new Evaluation(false, false, null, null);
        }

        // ASP.NET Core FileResultHelper only activates range processing on GET/HEAD.
        // Without ETag/LastModified validators, If-Range does not suppress Range processing.
        if (!HttpMethods.IsGet(request.Method))
        {
            return new Evaluation(true, false, null, null);
        }

        var rawRange = request.Headers.Range;
        if (StringValues.IsNullOrEmpty(rawRange) || rawRange.Count != 1)
        {
            return new Evaluation(true, false, null, null);
        }

        if (!RangeHeaderValue.TryParse(rawRange[0], out var parsedRange) ||
            parsedRange.Ranges.Count != 1)
        {
            // Malformed or multi-range headers are ignored by ASP.NET Core,
            // which falls back to serving the full file with 200 OK.
            return new Evaluation(true, false, null, null);
        }

        var rangeItem = parsedRange.Ranges.First();
        if (rangeItem.From.HasValue)
        {
            long start = rangeItem.From.Value;
            if (start >= contentLength)
            {
                // Unsatisfiable range -> ASP.NET Core returns 416 with no content.
                return new Evaluation(false, false, null, null);
            }

            long end = rangeItem.To.HasValue
                ? Math.Min(rangeItem.To.Value, contentLength - 1)
                : contentLength - 1;

            if (end < start)
            {
                return new Evaluation(false, false, null, null);
            }

            return new Evaluation(true, true, start, end);
        }

        if (rangeItem.To.HasValue)
        {
            long suffixLength = rangeItem.To.Value;
            if (suffixLength <= 0)
            {
                // bytes=-0 is unsatisfiable -> ASP.NET Core returns 416 with no content.
                return new Evaluation(false, false, null, null);
            }

            long start = Math.Max(0L, contentLength - suffixLength);
            long end = contentLength - 1;
            return new Evaluation(true, true, start, end);
        }

        return new Evaluation(true, false, null, null);
    }

    public static string FormatAuditDescription(
        string baseDescription,
        Evaluation evaluation,
        long contentLength)
    {
        if (!evaluation.IsPartialRange ||
            evaluation.RangeStart is not { } start ||
            evaluation.RangeEnd is not { } end)
        {
            return baseDescription;
        }

        return $"{baseDescription} (نطاق جزئي: bytes {start}-{end}/{contentLength})";
    }
}
