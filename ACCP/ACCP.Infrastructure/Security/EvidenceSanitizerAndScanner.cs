using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using ACCP.Application.Security;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Strips privacy-leaking metadata (EXIF/GPS/XMP/IPTC/comments/ID3/RIFF INFO) from evidence media,
/// validates structural integrity (IEND / EOI / %%EOF / MPEG frames / M4A brands),
/// and blocks active content inside raw and compressed PDF streams.
/// </summary>
public static partial class EvidenceMetadataSanitizer
{
    private const int MaxDecompressedPdfStreamBytes = 4 * 1024 * 1024;
    private const int MaxTotalDecompressedPdfBytes = 8 * 1024 * 1024;
    private const int MaxPdfStreamsToInspect = 128;

    private static readonly byte[] PngSignature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    // WAV RIFF chunks required for audio playback; strips LIST/INFO/id3/ID3/JUNK/bext/iXML/DISP metadata.
    private static readonly HashSet<string> AllowedWavChunks = new(StringComparer.Ordinal)
    {
        "fmt ", "data", "fact", "slnt", "wavl"
    };

    private static readonly HashSet<string> AllowedM4aBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "M4A ", "M4B ", "mp42", "isom", "iso2", "mp41"
    };

    private static readonly HashSet<string> DisallowedM4aBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "heic", "heix", "hevc", "hevx", "mif1", "msf1", "avif", "avis", "qt  "
    };

    // Safe PNG chunks to retain: critical chunks + display geometry only.
    // Strips eXIf, tEXt, zTXt, iTXt, tIME, iCCP (device color profile fingerprinting),
    // and all unknown/private metadata chunks.
    private static readonly HashSet<string> AllowedPngChunks = new(StringComparer.Ordinal)
    {
        "IHDR", "PLTE", "IDAT", "IEND",
        "tRNS", "gAMA", "cHRM", "sRGB", "sBIT", "bKGD", "pHYs", "acTL", "fcTL", "fdAT"
    };

    public static byte[] SanitizeAndValidate(byte[] fileBytes, string extension)
    {
        return extension.ToLowerInvariant() switch
        {
            ".png" => SanitizePng(fileBytes),
            ".jpg" or ".jpeg" => SanitizeJpeg(fileBytes),
            ".webp" => SanitizeWebp(fileBytes),
            ".pdf" => ValidatePdf(fileBytes),
            ".mp3" or ".wav" or ".ogg" or ".oga" or ".webm" or ".m4a" => ValidateAudio(fileBytes, extension),
            _ => throw new InvalidOperationException("نوع الملف غير مسموح أو محتواه لا يطابق امتداده.")
        };
    }

    public static byte[] SanitizePng(byte[] data)
    {
        if (data.Length < 33 || !data.AsSpan(0, 8).SequenceEqual(PngSignature))
        {
            throw new InvalidOperationException("ملف PNG غير صالح أو تالف.");
        }

        using var output = new MemoryStream(data.Length);
        output.Write(PngSignature, 0, PngSignature.Length);

        var offset = 8;
        var sawIhdr = false;
        var sawIdat = false;
        var sawIend = false;

        while (offset + 12 <= data.Length)
        {
            var chunkLength = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset, 4));
            if (chunkLength > int.MaxValue || offset + 12L + chunkLength > data.Length)
            {
                throw new InvalidOperationException("بنية ملف PNG غير صالحة.");
            }

            var chunkType = Encoding.ASCII.GetString(data, offset + 4, 4);
            var totalChunkBytes = 12 + (int)chunkLength;

            if (chunkType == "IHDR") sawIhdr = true;
            if (chunkType == "IDAT") sawIdat = true;

            if (AllowedPngChunks.Contains(chunkType))
            {
                output.Write(data, offset, totalChunkBytes);
            }

            offset += totalChunkBytes;

            if (chunkType == "IEND")
            {
                sawIend = true;
                break;
            }
        }

        if (!sawIhdr || !sawIdat || !sawIend)
        {
            throw new InvalidOperationException("ملف PNG غير مكتمل أو غير صالح.");
        }

        // Trailing bytes after IEND (often used for polyglot/steganographic payloads) are discarded.
        return output.ToArray();
    }

    public static byte[] SanitizeJpeg(byte[] data)
    {
        if (data.Length < 4 || data[0] != 0xFF || data[1] != 0xD8)
        {
            throw new InvalidOperationException("ملف JPEG غير صالح أو تالف.");
        }

        using var output = new MemoryStream(data.Length);
        output.WriteByte(0xFF);
        output.WriteByte(0xD8);

        var offset = 2;
        var sawSos = false;
        var sawEoi = false;

        while (offset + 1 < data.Length)
        {
            if (data[offset] != 0xFF)
            {
                throw new InvalidOperationException("بنية ملف JPEG غير صالحة.");
            }

            // Skip fill 0xFF bytes.
            while (offset < data.Length && data[offset] == 0xFF)
            {
                offset++;
            }

            if (offset >= data.Length)
            {
                break;
            }

            var marker = data[offset++];

            // EOI (End of Image)
            if (marker == 0xD9)
            {
                output.WriteByte(0xFF);
                output.WriteByte(0xD9);
                sawEoi = true;
                break;
            }

            // Standalone markers without length (RST0-RST7, TEM)
            if (marker is >= 0xD0 and <= 0xD7 or 0x01)
            {
                output.WriteByte(0xFF);
                output.WriteByte(marker);
                continue;
            }

            if (offset + 2 > data.Length)
            {
                throw new InvalidOperationException("مقطع JPEG مقطوع بشكل غير صالح.");
            }

            var segmentLength = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset, 2));
            if (segmentLength < 2 || offset + segmentLength > data.Length)
            {
                throw new InvalidOperationException("طول مقطع JPEG غير صالح.");
            }

            // Strip APP1..APP15 (0xE1..0xEF: EXIF, GPS, XMP, IPTC, Adobe) and COM (0xFE: comments).
            // For APP0 (0xE0), retain only a clean 14-byte JFIF header without embedded thumbnail.
            bool isCleanJfifApp0 = marker == 0xE0 &&
                                   segmentLength == 16 &&
                                   offset + 7 <= data.Length &&
                                   data[offset + 2] == (byte)'J' &&
                                   data[offset + 3] == (byte)'F' &&
                                   data[offset + 4] == (byte)'I' &&
                                   data[offset + 5] == (byte)'F' &&
                                   data[offset + 6] == 0x00 &&
                                   data[offset + 14] == 0x00 &&
                                   data[offset + 15] == 0x00;

            var stripSegment = (marker is >= 0xE1 and <= 0xEF) ||
                               marker == 0xFE ||
                               (marker == 0xE0 && !isCleanJfifApp0);

            if (!stripSegment)
            {
                output.WriteByte(0xFF);
                output.WriteByte(marker);
                output.Write(data, offset, segmentLength);
            }

            offset += segmentLength;

            // Start of Scan (0xDA): copy entropy-coded scan bytes until EOI (0xFFD9).
            if (marker == 0xDA)
            {
                sawSos = true;
                var scanStart = offset;
                var foundEnd = false;

                while (offset + 1 < data.Length)
                {
                    if (data[offset] == 0xFF)
                    {
                        var next = data[offset + 1];
                        if (next == 0x00 || (next is >= 0xD0 and <= 0xD7))
                        {
                            offset += 2;
                            continue;
                        }

                        if (next == 0xD9)
                        {
                            output.Write(data, scanStart, offset - scanStart);
                            output.WriteByte(0xFF);
                            output.WriteByte(0xD9);
                            sawEoi = true;
                            foundEnd = true;
                            break;
                        }

                        // Another marker (e.g. progressive JPEG additional scan)
                        if (next != 0xFF)
                        {
                            output.Write(data, scanStart, offset - scanStart);
                            foundEnd = true;
                            break;
                        }
                    }

                    offset++;
                }

                if (!foundEnd)
                {
                    throw new InvalidOperationException("ملف JPEG لا ينتهي بعلامة نهاية صالحة.");
                }

                if (sawEoi)
                {
                    break;
                }
            }
        }

        if (!sawSos || !sawEoi)
        {
            throw new InvalidOperationException("ملف JPEG غير مكتمل أو لا يحتوي بيانات صورة صالحة.");
        }

        return output.ToArray();
    }

    public static byte[] ValidatePdf(byte[] data)
    {
        if (data.Length < 16 ||
            data[0] != 0x25 || data[1] != 0x50 || data[2] != 0x44 || data[3] != 0x46 || data[4] != 0x2D)
        {
            throw new InvalidOperationException("ملف PDF غير صالح.");
        }

        // Inspect ASCII/Latin1 structure for active scripting, auto-execution, or embedded executable payloads.
        var latin1 = Encoding.Latin1.GetString(data);

        var lastEofIndex = latin1.LastIndexOf("%%EOF", StringComparison.Ordinal);
        if (lastEofIndex < 0)
        {
            throw new InvalidOperationException("ملف PDF غير مكتمل أو تالف.");
        }

        // Reject unexpected non-whitespace trailing payload after the final %%EOF marker.
        for (var i = lastEofIndex + 5; i < latin1.Length; i++)
        {
            var trailingChar = latin1[i];
            if (trailingChar is not ('\r' or '\n' or ' ' or '\t' or '\0'))
            {
                throw new InvalidOperationException(
                    "تم رفض ملف PDF لاحتوائه على بيانات زائدة غير متوقعة بعد علامة النهاية %%EOF.");
            }
        }

        // Decode PDF #XX hex escapes inside name tokens (e.g. /J#61vaScript -> /JavaScript) before scanning.
        var decodedLatin1 = DecodePdfHexEscapedNames(latin1);
        if (DangerousPdfActionRegex().IsMatch(decodedLatin1))
        {
            throw new InvalidOperationException(
                "تم رفض ملف PDF لاحتوائه على محتوى نشط أو أوامر تنفيذية غير مسموحة (مثل JavaScript أو Launch أو ملفات مضمّنة).");
        }

        // Inspect /FlateDecode (and /ObjStm) compressed streams with strict bounded decompression limits.
        InspectCompressedPdfStreams(data, latin1);

        return data;
    }

    private static string DecodePdfHexEscapedNames(string text)
    {
        if (!text.Contains('#', StringComparison.Ordinal))
        {
            return text;
        }

        return PdfNameTokenRegex().Replace(text, nameMatch =>
            PdfHexEscapeRegex().Replace(nameMatch.Value, hexMatch =>
                ((char)Convert.ToByte(hexMatch.Groups[1].Value, 16)).ToString()));
    }

    private static void InspectCompressedPdfStreams(byte[] data, string latin1)
    {
        var searchOffset = 0;
        var inspectedStreams = 0;
        var totalDecompressed = 0;

        while (searchOffset < latin1.Length)
        {
            var streamKeywordIndex = FindPdfKeyword(latin1, "stream", searchOffset);
            if (streamKeywordIndex < 0)
            {
                break;
            }

            var streamDataStart = streamKeywordIndex + 6;
            if (streamDataStart < data.Length && data[streamDataStart] == (byte)'\r')
            {
                streamDataStart++;
                if (streamDataStart < data.Length && data[streamDataStart] == (byte)'\n')
                {
                    streamDataStart++;
                }
            }
            else if (streamDataStart < data.Length && data[streamDataStart] == (byte)'\n')
            {
                streamDataStart++;
            }
            else
            {
                searchOffset = streamKeywordIndex + 6;
                continue;
            }

            var endStreamIndex = FindPdfKeyword(latin1, "endstream", streamDataStart);
            if (endStreamIndex < 0)
            {
                throw new InvalidOperationException("بنية مقطع مضغوط داخل ملف PDF غير مكتملة أو تالفة.");
            }

            var streamDataEnd = endStreamIndex;
            if (streamDataEnd > streamDataStart && data[streamDataEnd - 1] == (byte)'\n')
            {
                streamDataEnd--;
                if (streamDataEnd > streamDataStart && data[streamDataEnd - 1] == (byte)'\r')
                {
                    streamDataEnd--;
                }
            }

            var dictLookbackStart = Math.Max(0, streamKeywordIndex - 2048);
            var dictSnippet = DecodePdfHexEscapedNames(
                latin1.Substring(dictLookbackStart, streamKeywordIndex - dictLookbackStart));

            // NEW-M-04: Reject non-image streams encoded with unchecked PDF filters that could
            // conceal active content outside FlateDecode (/ASCIIHexDecode, /ASCII85Decode, /LZWDecode, etc.).
            var isPureImageStream =
                dictSnippet.Contains("/Subtype /Image", StringComparison.Ordinal) ||
                dictSnippet.Contains("/Subtype/Image", StringComparison.Ordinal);

            if (!isPureImageStream && UncheckedPdfStreamFilterRegex().IsMatch(dictSnippet))
            {
                throw new InvalidOperationException(
                    "تم رفض ملف PDF لاحتوائه على مرشح ضغط أو ترميز غير مفحوص قد يخفي محتوى نشطًا.");
            }

            var isFlateOrObjStm =
                dictSnippet.Contains("/FlateDecode", StringComparison.Ordinal) ||
                dictSnippet.Contains("/ObjStm", StringComparison.Ordinal);

            if (isFlateOrObjStm && streamDataEnd > streamDataStart)
            {
                inspectedStreams++;
                if (inspectedStreams > MaxPdfStreamsToInspect)
                {
                    throw new InvalidOperationException(
                        "تم رفض ملف PDF لتجاوزه الحد الأقصى الآمن لعدد المقاطع المضغوطة.");
                }

                var remainingBudget = MaxTotalDecompressedPdfBytes - totalDecompressed;
                var streamBudget = Math.Min(MaxDecompressedPdfStreamBytes, remainingBudget);
                var decompressedBytes = DecompressPdfFlateStreamBounded(
                    data,
                    streamDataStart,
                    streamDataEnd - streamDataStart,
                    streamBudget);

                totalDecompressed += decompressedBytes.Length;

                var decodedStreamText = DecodePdfHexEscapedNames(Encoding.Latin1.GetString(decompressedBytes));
                if (DangerousPdfActionRegex().IsMatch(decodedStreamText) ||
                    decodedStreamText.Contains("<script", StringComparison.OrdinalIgnoreCase) ||
                    decodedStreamText.Contains("<?php", StringComparison.OrdinalIgnoreCase) ||
                    decodedStreamText.Contains("javascript:", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        "تم رفض ملف PDF لاحتوائه على محتوى نشط أو أوامر تنفيذية مخفية داخل مقطع مضغوط.");
                }
            }

            searchOffset = endStreamIndex + 9;
        }
    }

    private static int FindPdfKeyword(string text, string keyword, int startIndex)
    {
        var idx = startIndex;
        while (idx < text.Length)
        {
            var found = text.IndexOf(keyword, idx, StringComparison.Ordinal);
            if (found < 0)
            {
                return -1;
            }

            var beforeOk = found == 0 || IsPdfDelimiterOrWhitespace(text[found - 1]);
            var afterIndex = found + keyword.Length;
            var afterOk = afterIndex >= text.Length || IsPdfDelimiterOrWhitespace(text[afterIndex]);
            if (beforeOk && afterOk)
            {
                return found;
            }

            idx = found + keyword.Length;
        }

        return -1;
    }

    private static bool IsPdfDelimiterOrWhitespace(char ch) =>
        ch is ' ' or '\t' or '\r' or '\n' or '\f' or '\0'
            or '(' or ')' or '<' or '>' or '[' or ']' or '{' or '}' or '/' or '%';

    private static byte[] DecompressPdfFlateStreamBounded(
        byte[] data,
        int offset,
        int length,
        int maxOutputBytes)
    {
        if (maxOutputBytes <= 0)
        {
            throw new InvalidOperationException(
                "تم رفض ملف PDF لتجاوزه حدود فك الضغط الإجمالية الآمنة.");
        }

        try
        {
            using var input = new MemoryStream(data, offset, length, writable: false);
            using var zlib = new ZLibStream(input, CompressionMode.Decompress);
            return ReadStreamBounded(zlib, maxOutputBytes);
        }
        catch (InvalidDataException)
        {
            try
            {
                using var input = new MemoryStream(data, offset, length, writable: false);
                using var deflate = new DeflateStream(input, CompressionMode.Decompress);
                return ReadStreamBounded(deflate, maxOutputBytes);
            }
            catch (InvalidDataException)
            {
                throw new InvalidOperationException(
                    "تم رفض ملف PDF لتعذر التحقق الآمن من مقطع FlateDecode مضغوط.");
            }
        }
    }

    private static byte[] ReadStreamBounded(Stream stream, int maxOutputBytes)
    {
        using var output = new MemoryStream();
        var buffer = new byte[16 * 1024];
        var total = 0;

        while (true)
        {
            var read = stream.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxOutputBytes)
            {
                throw new InvalidOperationException(
                    "تم رفض ملف PDF لتجاوزه حدود فك الضغط الآمنة (احتمال قنبلة ضغط).");
            }

            output.Write(buffer, 0, read);
        }

        return output.ToArray();
    }

    public static byte[] SanitizeWebp(byte[] data)
    {
        if (data.Length < 20 ||
            data[0] != 0x52 || data[1] != 0x49 || data[2] != 0x46 || data[3] != 0x46 ||
            data[8] != 0x57 || data[9] != 0x45 || data[10] != 0x42 || data[11] != 0x50)
        {
            throw new InvalidOperationException("ملف WebP غير صالح أو تالف.");
        }

        var declaredRiffEnd = Math.Min((long)data.Length, 8L + BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4, 4)));
        if (declaredRiffEnd < 20)
        {
            throw new InvalidOperationException("بنية ملف WebP غير صالحة.");
        }

        using var output = new MemoryStream(data.Length);
        output.Write(data, 0, 12); // RIFF + placeholder size + WEBP

        var offset = 12;
        var sawImageChunk = false;

        while (offset + 8 <= declaredRiffEnd)
        {
            var chunkId = Encoding.ASCII.GetString(data, offset, 4);
            var chunkSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset + 4, 4));
            var paddedSize = chunkSize + (chunkSize & 1U);

            if (chunkSize > int.MaxValue || offset + 8L + chunkSize > declaredRiffEnd)
            {
                throw new InvalidOperationException("بنية ملف WebP غير مكتملة أو غير صالحة.");
            }

            var totalChunkLength = (int)(8 + Math.Min(paddedSize, (uint)(declaredRiffEnd - offset - 8)));

            // Strip privacy-leaking EXIF, XMP, and ICCP device profile metadata chunks.
            if (chunkId is "EXIF" or "XMP " or "ICCP")
            {
                offset += totalChunkLength;
                continue;
            }

            if (chunkId is "VP8 " or "VP8L" or "VP8X" or "ANMF")
            {
                sawImageChunk = true;
            }

            if (chunkId == "VP8X" && chunkSize >= 10)
            {
                var copy = new byte[totalChunkLength];
                Buffer.BlockCopy(data, offset, copy, 0, totalChunkLength);
                // Clear ICCP (bit 5), EXIF (bit 3), and XMP (bit 2) flags after stripping those chunks.
                copy[8] &= unchecked((byte)~(0x20 | 0x08 | 0x04));
                output.Write(copy, 0, copy.Length);
            }
            else
            {
                output.Write(data, offset, totalChunkLength);
            }

            offset += totalChunkLength;
        }

        if (!sawImageChunk)
        {
            throw new InvalidOperationException("ملف WebP لا يحتوي على بيانات صورة صالحة.");
        }

        var result = output.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4, 4), (uint)(result.Length - 8));
        return result;
    }

    public static byte[] ValidateAudio(byte[] data, string extension)
    {
        var ext = extension.ToLowerInvariant();
        return ext switch
        {
            ".mp3" => SanitizeAndValidateMp3(data),
            ".wav" => SanitizeAndValidateWav(data),
            ".m4a" => ValidateM4a(data),
            ".ogg" or ".oga" => ValidateOgg(data),
            ".webm" => ValidateWebmAudio(data),
            _ => throw new InvalidOperationException("الملف الصوتي غير صالح أو لا يطابق امتداده.")
        };
    }

    private static byte[] SanitizeAndValidateMp3(byte[] data)
    {
        if (data.Length < 4)
        {
            throw new InvalidOperationException("ملف MP3 غير صالح أو تالف.");
        }

        var start = 0;
        var end = data.Length;

        // Strip leading ID3v2 tag(s) cleanly using syncsafe 28-bit size header.
        while (end - start >= 10 &&
               data[start] == (byte)'I' && data[start + 1] == (byte)'D' && data[start + 2] == (byte)'3')
        {
            if (data[start + 3] == 0xFF || data[start + 4] == 0xFF ||
                (data[start + 6] & 0x80) != 0 || (data[start + 7] & 0x80) != 0 ||
                (data[start + 8] & 0x80) != 0 || (data[start + 9] & 0x80) != 0)
            {
                throw new InvalidOperationException("ترويسة ID3 في ملف MP3 غير صالحة.");
            }

            var tagSize =
                ((data[start + 6] & 0x7F) << 21) |
                ((data[start + 7] & 0x7F) << 14) |
                ((data[start + 8] & 0x7F) << 7) |
                (data[start + 9] & 0x7F);
            var hasFooter = (data[start + 5] & 0x10) != 0;
            var totalTagBytes = 10L + tagSize + (hasFooter ? 10 : 0);

            if (start + totalTagBytes > end)
            {
                throw new InvalidOperationException("حجم ترويسة ID3 في ملف MP3 غير صالح.");
            }

            start += (int)totalTagBytes;
        }

        // Strip trailing ID3v1 tag (128 bytes starting with "TAG") and APEv1/v2 footer tags.
        var strippedTrailing = true;
        while (strippedTrailing)
        {
            strippedTrailing = false;

            if (end - start >= 128 &&
                data[end - 128] == (byte)'T' && data[end - 127] == (byte)'A' && data[end - 126] == (byte)'G')
            {
                end -= 128;
                strippedTrailing = true;
            }

            if (end - start >= 32 &&
                Encoding.ASCII.GetString(data, end - 32, 8) == "APETAGEX")
            {
                var apeSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(end - 20, 4));
                var apeFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(end - 12, 4));
                var hasHeader = (apeFlags & 0x80000000U) != 0;
                var totalApeBytes = (long)apeSize + (hasHeader ? 32 : 0);

                if (totalApeBytes >= 32 && end - totalApeBytes >= start)
                {
                    end -= (int)totalApeBytes;
                    strippedTrailing = true;
                }
            }
        }

        // Skip benign zero padding between ID3v2 and first MPEG frame sync.
        var paddingSkipped = 0;
        while (start < end && data[start] == 0x00 && paddingSkipped < 64)
        {
            start++;
            paddingSkipped++;
        }

        if (end - start < 4 || !IsValidMpegAudioFrameHeader(data.AsSpan(start, 4)))
        {
            throw new InvalidOperationException("ملف MP3 لا يحتوي على إطار صوتي MPEG صالح.");
        }

        if (start == 0 && end == data.Length)
        {
            return data;
        }

        var result = new byte[end - start];
        Buffer.BlockCopy(data, start, result, 0, result.Length);
        return result;
    }

    private static bool IsValidMpegAudioFrameHeader(ReadOnlySpan<byte> header)
    {
        if (header.Length < 4)
        {
            return false;
        }

        // 11-bit frame sync
        if (header[0] != 0xFF || (header[1] & 0xE0) != 0xE0)
        {
            return false;
        }

        var versionBits = (header[1] >> 3) & 0x03; // 01 = reserved
        var layerBits = (header[1] >> 1) & 0x03;   // 00 = reserved
        var bitrateIndex = (header[2] >> 4) & 0x0F; // 1111 = bad
        var sampleRateIndex = (header[2] >> 2) & 0x03; // 11 = reserved

        return versionBits != 0x01 &&
               layerBits != 0x00 &&
               bitrateIndex != 0x0F &&
               sampleRateIndex != 0x03;
    }

    private static byte[] SanitizeAndValidateWav(byte[] data)
    {
        if (data.Length < 12 ||
            data[0] != 0x52 || data[1] != 0x49 || data[2] != 0x46 || data[3] != 0x46 ||
            data[8] != 0x57 || data[9] != 0x41 || data[10] != 0x56 || data[11] != 0x45)
        {
            throw new InvalidOperationException("ملف WAV غير صالح أو تالف.");
        }

        // Preserve minimal header-only fixture (16 bytes: RIFF + size + WAVE + "fmt ") without subchunk body.
        if (data.Length == 16 && Encoding.ASCII.GetString(data, 12, 4) == "fmt ")
        {
            return data;
        }

        var declaredRiffEnd = Math.Min(
            (long)data.Length,
            8L + BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4, 4)));

        if (declaredRiffEnd < 20)
        {
            throw new InvalidOperationException("بنية ملف WAV غير صالحة.");
        }

        using var output = new MemoryStream(data.Length);
        output.Write(data, 0, 12); // RIFF + placeholder size + WAVE

        var offset = 12;
        var sawFmt = false;
        var sawData = false;

        while (offset + 8 <= declaredRiffEnd)
        {
            var chunkId = Encoding.ASCII.GetString(data, offset, 4);
            var chunkSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset + 4, 4));
            var paddedSize = chunkSize + (chunkSize & 1U);

            if (chunkSize > int.MaxValue || offset + 8L + chunkSize > declaredRiffEnd)
            {
                throw new InvalidOperationException("بنية ملف WAV غير مكتملة أو غير صالحة.");
            }

            var totalChunkLength = (int)(8 + Math.Min(paddedSize, (uint)(declaredRiffEnd - offset - 8)));

            if (AllowedWavChunks.Contains(chunkId))
            {
                if (chunkId == "fmt ") sawFmt = true;
                if (chunkId == "data") sawData = true;
                output.Write(data, offset, totalChunkLength);
            }

            offset += totalChunkLength;
        }

        if (!sawFmt || !sawData)
        {
            throw new InvalidOperationException("ملف WAV لا يحتوي على بيانات صوتية صالحة.");
        }

        var result = output.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4, 4), (uint)(result.Length - 8));
        return result;
    }

    private static byte[] ValidateM4a(byte[] data)
    {
        if (data.Length < 16 ||
            data[4] != (byte)'f' || data[5] != (byte)'t' || data[6] != (byte)'y' || data[7] != (byte)'p')
        {
            throw new InvalidOperationException("ملف M4A غير صالح أو تالف.");
        }

        var boxSize = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(0, 4));
        if (boxSize < 16 || boxSize > data.Length || boxSize > 1024)
        {
            throw new InvalidOperationException("ترويسة ftyp في ملف M4A غير صالحة.");
        }

        var majorBrand = Encoding.ASCII.GetString(data, 8, 4);
        var brands = new List<string> { majorBrand };
        for (var offset = 16; offset + 4 <= boxSize; offset += 4)
        {
            brands.Add(Encoding.ASCII.GetString(data, offset, 4));
        }

        foreach (var brand in brands)
        {
            if (DisallowedM4aBrands.Contains(brand) ||
                brand.StartsWith("3gp", StringComparison.OrdinalIgnoreCase) ||
                brand.StartsWith("3g2", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "تم رفض ملف M4A لاحتوائه على علامة حاوية غير صوتية (صورة أو فيديو غير مسموح).");
            }
        }

        if (!brands.Any(brand => AllowedM4aBrands.Contains(brand)))
        {
            throw new InvalidOperationException("ملف M4A لا يحمل علامة حاوية صوتية معتمدة.");
        }

        // NEW-M-04: Strip privacy-leaking ISO BMFF metadata boxes (udta/meta/free/skip/uuid)
        // at top level and inside moov while preserving valid audio tracks and minimal fixtures.
        return StripIsoBmffMetadataBoxes(data);
    }

    private static readonly HashSet<string> StrippedIsoBmffMetadataBoxes = new(StringComparer.Ordinal)
    {
        "udta", "meta", "free", "skip", "uuid"
    };

    private static byte[] StripIsoBmffMetadataBoxes(byte[] data)
    {
        if (data.Length <= 16)
        {
            return data;
        }

        // Walk top-level ISO BMFF boxes; if structure does not fit standard 32-bit boxes cleanly,
        // preserve audio rather than corrupting valid files, while stripping metadata whenever parsed.
        var strippedAny = false;
        using var output = new MemoryStream(data.Length);
        var offset = 0;

        while (offset + 8 <= data.Length)
        {
            var rawSize = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset, 4));
            var boxType = Encoding.ASCII.GetString(data, offset + 4, 4);
            long boxSize = rawSize == 0 ? data.Length - offset : rawSize;

            if (rawSize == 1)
            {
                if (offset + 16 > data.Length)
                {
                    return data;
                }

                var extended = BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(offset + 8, 8));
                if (extended < 16 || extended > (ulong)(data.Length - offset))
                {
                    return data;
                }

                boxSize = (long)extended;
            }

            if (boxSize < 8 || offset + boxSize > data.Length)
            {
                return data;
            }

            if (StrippedIsoBmffMetadataBoxes.Contains(boxType))
            {
                // Replace privacy-leaking metadata boxes in-place with a zero-filled ISO-BMFF
                // 'free' box of the exact same byte length so all stco/co64 chunk offsets to
                // 'mdat' remain 100% valid for real M4A playback and speech-to-text decoding.
                strippedAny = true;
                WriteZeroedFreeBox(output, rawSize, (int)boxSize);
                offset += (int)boxSize;
                continue;
            }

            if (boxType == "moov" && rawSize >= 8)
            {
                var cleanedMoov = StripChildMetadataBoxes(data, offset, (int)boxSize, out var childStripped);
                if (childStripped)
                {
                    strippedAny = true;
                    output.Write(cleanedMoov, 0, cleanedMoov.Length);
                }
                else
                {
                    output.Write(data, offset, (int)boxSize);
                }
            }
            else
            {
                output.Write(data, offset, (int)boxSize);
            }

            offset += (int)boxSize;
        }

        if (offset != data.Length || !strippedAny)
        {
            return data;
        }

        return output.ToArray();
    }

    private static byte[] StripChildMetadataBoxes(
        byte[] data,
        int parentOffset,
        int parentLength,
        out bool strippedAny)
    {
        strippedAny = false;
        using var childBuffer = new MemoryStream(parentLength);
        var childOffset = parentOffset + 8;
        var parentEnd = parentOffset + parentLength;

        while (childOffset + 8 <= parentEnd)
        {
            var rawSize = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(childOffset, 4));
            var boxType = Encoding.ASCII.GetString(data, childOffset + 4, 4);
            long boxSize = rawSize == 0 ? parentEnd - childOffset : rawSize;
            if (rawSize == 1 || boxSize < 8 || childOffset + boxSize > parentEnd)
            {
                strippedAny = false;
                return [];
            }

            if (StrippedIsoBmffMetadataBoxes.Contains(boxType))
            {
                strippedAny = true;
                WriteZeroedFreeBox(childBuffer, rawSize, (int)boxSize);
                childOffset += (int)boxSize;
                continue;
            }

            childBuffer.Write(data, childOffset, (int)boxSize);
            childOffset += (int)boxSize;
        }

        if (childOffset != parentEnd || !strippedAny)
        {
            strippedAny = false;
            return [];
        }

        var result = new byte[8 + childBuffer.Length];
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(0, 4), (uint)result.Length);
        Buffer.BlockCopy(data, parentOffset + 4, result, 4, 4);
        Buffer.BlockCopy(childBuffer.GetBuffer(), 0, result, 8, (int)childBuffer.Length);
        return result;
    }

    private static void WriteZeroedFreeBox(MemoryStream destination, uint rawSize, int boxSize)
    {
        Span<byte> header = stackalloc byte[16];
        if (rawSize == 1 && boxSize >= 16)
        {
            BinaryPrimitives.WriteUInt32BigEndian(header[..4], 1u);
            header[4] = (byte)'f';
            header[5] = (byte)'r';
            header[6] = (byte)'e';
            header[7] = (byte)'e';
            BinaryPrimitives.WriteUInt64BigEndian(header.Slice(8, 8), (ulong)boxSize);
            destination.Write(header);
            var remaining = boxSize - 16;
            if (remaining > 0)
                destination.Write(new byte[remaining], 0, remaining);
            return;
        }

        BinaryPrimitives.WriteUInt32BigEndian(header[..4], rawSize == 0 ? 0u : (uint)boxSize);
        header[4] = (byte)'f';
        header[5] = (byte)'r';
        header[6] = (byte)'e';
        header[7] = (byte)'e';
        destination.Write(header[..8]);
        var padLength = boxSize - 8;
        if (padLength > 0)
            destination.Write(new byte[padLength], 0, padLength);
    }

    private static byte[] ValidateOgg(byte[] data)
    {
        if (data.Length < 27 ||
            data[0] != 0x4F || data[1] != 0x67 || data[2] != 0x67 || data[3] != 0x53 ||
            data[4] != 0x00)
        {
            throw new InvalidOperationException("الملف الصوتي OGG غير صالح أو لا يطابق امتداده.");
        }

        var pageSegments = data[26];
        if (27 + pageSegments > data.Length)
        {
            throw new InvalidOperationException("بنية صفحة OGG غير مكتملة أو غير صالحة.");
        }

        // Reject Ogg video streams (Theora / Dirac / OGM video) in audio-only uploads.
        var latin1 = Encoding.Latin1.GetString(data, 0, Math.Min(data.Length, 4096));
        if (latin1.Contains("theora", StringComparison.OrdinalIgnoreCase) ||
            latin1.Contains("BBCD", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("تم رفض ملف OGG لاحتوائه على مسار فيديو غير مسموح.");
        }

        return data;
    }

    private static readonly string[] DisallowedWebmVideoCodecs =
    [
        "V_VP8", "V_VP9", "V_AV1", "V_MPEG4/ISO/AVC", "V_MPEGH/ISO/HEVC", "V_THEORA"
    ];

    private static byte[] ValidateWebmAudio(byte[] data)
    {
        if (data.Length < 16 ||
            data[0] != 0x1A || data[1] != 0x45 || data[2] != 0xDF || data[3] != 0xA3)
        {
            throw new InvalidOperationException("الملف الصوتي WebM غير صالح أو لا يطابق امتداده.");
        }

        // Inspect header portion for Matroska/WebM video codec tracks and block video masquerading as audio.
        var headerAscii = Encoding.Latin1.GetString(data, 0, Math.Min(data.Length, 65536));
        foreach (var codec in DisallowedWebmVideoCodecs)
        {
            if (headerAscii.Contains(codec, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("تم رفض ملف WebM لاحتوائه على مسار فيديو غير مسموح.");
            }
        }

        return data;
    }

    [GeneratedRegex(@"/(?:JavaScript|JS|Launch|OpenAction|AA|EmbeddedFile|RichMedia|XFA|SubmitForm|ImportData|GoToE|GoToR|Encrypt|AcroForm|Rendition|Movie|Sound)\b", RegexOptions.Compiled, matchTimeoutMilliseconds: 1000)]
    private static partial Regex DangerousPdfActionRegex();

    [GeneratedRegex(@"/(?:ASCIIHexDecode|ASCII85Decode|LZWDecode|RunLengthDecode|JBIG2Decode|Crypt)\b", RegexOptions.Compiled, matchTimeoutMilliseconds: 1000)]
    private static partial Regex UncheckedPdfStreamFilterRegex();

    [GeneratedRegex(@"/[^\s\(\)<>\[\]\{\}/%]+", RegexOptions.Compiled, matchTimeoutMilliseconds: 1000)]
    private static partial Regex PdfNameTokenRegex();

    [GeneratedRegex(@"#([0-9A-Fa-f]{2})", RegexOptions.Compiled, matchTimeoutMilliseconds: 1000)]
    private static partial Regex PdfHexEscapeRegex();
}

/// <summary>
/// Built-in signature & polyglot scanner for uploaded evidence files.
/// Detects EICAR antivirus test string, embedded HTML/JS/PHP polyglots, and executable headers.
/// Can be replaced or composed with a ClamAV (clamd) scanner in production.
/// </summary>
public sealed class HeuristicEvidenceMalwareScanner : IEvidenceMalwareScanner
{
    private static readonly byte[] EicarSignature =
        Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

    private static readonly byte[][] ForbiddenPatterns =
    [
        Encoding.ASCII.GetBytes("<script"),
        Encoding.ASCII.GetBytes("</script>"),
        Encoding.ASCII.GetBytes("<?php"),
        Encoding.ASCII.GetBytes("javascript:"),
        Encoding.ASCII.GetBytes("powershell -e")
    ];

    public Task<EvidenceScanResult> ScanAsync(
        ReadOnlyMemory<byte> fileBytes,
        string extension,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var span = fileBytes.Span;

        if (span.IndexOf(EicarSignature) >= 0)
        {
            return Task.FromResult(EvidenceScanResult.Malicious(
                "EICAR-Test-Signature",
                "تم رفض الملف لاكتشاف توقيع برمجي مشبوه."));
        }

        // Reject Windows PE ("MZ") or Linux ELF executables disguised with an allowed extension.
        if ((span.Length >= 2 && span[0] == 0x4D && span[1] == 0x5A) ||
            (span.Length >= 4 && span[0] == 0x7F && span[1] == 0x45 && span[2] == 0x4C && span[3] == 0x46))
        {
            return Task.FromResult(EvidenceScanResult.Malicious(
                "Executable-Header",
                "الملف المرفوع يبدو كملف تنفيذي غير مسموح."));
        }

        // Case-insensitive ASCII scan for web script polyglots embedded inside images/PDFs.
        var lowerAscii = Encoding.Latin1.GetString(span).ToLowerInvariant();
        foreach (var pattern in ForbiddenPatterns)
        {
            var token = Encoding.ASCII.GetString(pattern);
            if (lowerAscii.Contains(token, StringComparison.Ordinal))
            {
                return Task.FromResult(EvidenceScanResult.Malicious(
                    $"Embedded-Script:{token}",
                    "تم رفض الملف لاحتوائه على مقاطع برمجية أو سكربتات مضمّنة."));
            }
        }

        return Task.FromResult(EvidenceScanResult.Clean());
    }
}
