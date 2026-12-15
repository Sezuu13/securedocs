<?php
/**
 * SecureDocs - Unified Multi-Format Export Service (CSV, XLSX, PDF)
 * Zero external dependencies: pure PHP CSV, OOXML XLSX (zlib), and PDF 1.4 generators.
 */

declare(strict_types=1);

if (!defined('SECUREDOCS_BOOTSTRAPPED')) {
    http_response_code(403);
    exit('Direct access prohibited.');
}

/**
 * Normalizes a user-supplied export format into 'csv', 'xlsx', or 'pdf'.
 */
function normalize_export_format(?string $format): string
{
    $fmt = strtolower(trim((string) $format));
    return in_array($fmt, ['csv', 'xlsx', 'pdf'], true) ? $fmt : 'csv';
}

/**
 * Streams a tabular dataset in CSV, XLSX, or PDF format with formula-injection protection.
 *
 * @param string               $format       'csv' | 'xlsx' | 'pdf'
 * @param string               $filenameBase Base filename without extension
 * @param string               $reportTitle  Human-readable title shown in XLSX/PDF header
 * @param string               $subtitle     Metadata/filter summary shown in XLSX/PDF
 * @param array<int, string>   $headers      Column header labels
 * @param array<int, array<int, mixed>> $rows Data rows (indexed arrays matching $headers)
 * @param array<int, float>    $colWeights   Optional relative column weights for PDF layout
 */
function stream_tabular_export(
    string $format,
    string $filenameBase,
    string $reportTitle,
    string $subtitle,
    array $headers,
    array $rows,
    array $colWeights = []
): never {
    $fmt = normalize_export_format($format);
    $safeBase = preg_replace('/[^A-Za-z0-9._-]+/', '_', $filenameBase) ?: 'securedocs_export';

    while (ob_get_level() > 0) {
        ob_end_clean();
    }

    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, no-cache, must-revalidate');

    if ($fmt === 'xlsx') {
        $binary = build_xlsx_binary($reportTitle, $subtitle, $headers, $rows);
        header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
        header('Content-Disposition: attachment; filename="' . $safeBase . '.xlsx"');
        header('Content-Length: ' . strlen($binary));
        echo $binary;
        exit;
    }

    if ($fmt === 'pdf') {
        $binary = build_pdf_binary($reportTitle, $subtitle, $headers, $rows, $colWeights);
        header('Content-Type: application/pdf');
        header('Content-Disposition: attachment; filename="' . $safeBase . '.pdf"');
        header('Content-Length: ' . strlen($binary));
        echo $binary;
        exit;
    }

    // Default: CSV
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $safeBase . '.csv"');
    $out = fopen('php://output', 'wb');
    if ($out !== false) {
        fwrite($out, "\xEF\xBB\xBF");
        fputcsv($out, $headers);
        foreach ($rows as $row) {
            $safeRow = [];
            foreach ($row as $cell) {
                $safeRow[] = csv_safe_cell($cell);
            }
            fputcsv($out, $safeRow);
        }
        fclose($out);
    }
    exit;
}

/**
 * Escapes XML text and strips invalid XML 1.0 control characters.
 */
function export_xml_escape(mixed $value): string
{
    $str = (string) $value;
    $str = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $str) ?? '';
    return htmlspecialchars($str, ENT_XML1 | ENT_QUOTES, 'UTF-8');
}

/**
 * Converts a 1-based column index to an Excel column letter (1 => A, 27 => AA).
 */
function export_xlsx_col_letter(int $colIndex): string
{
    $letter = '';
    while ($colIndex > 0) {
        $mod = ($colIndex - 1) % 26;
        $letter = chr(65 + $mod) . $letter;
        $colIndex = (int) (($colIndex - $mod) / 26);
    }
    return $letter;
}

/**
 * Builds an OOXML .xlsx binary in memory using pure-PHP ZIP + zlib compression.
 *
 * @param array<int, string> $headers
 * @param array<int, array<int, mixed>> $rows
 */
function build_xlsx_binary(string $title, string $subtitle, array $headers, array $rows): string
{
    $colCount = max(1, count($headers));
    $lastCol = export_xlsx_col_letter($colCount);

    // Compute auto column widths
    $widths = [];
    foreach ($headers as $i => $h) {
        $widths[$i] = max(12, min(48, mb_strlen((string) $h) + 4));
    }
    foreach ($rows as $row) {
        foreach ($headers as $i => $_) {
            $len = mb_strlen((string) ($row[$i] ?? ''));
            if ($len + 3 > $widths[$i]) {
                $widths[$i] = min(48, $len + 3);
            }
        }
    }

    $colsXml = "<cols>\n";
    foreach ($widths as $i => $w) {
        $idx = $i + 1;
        $colsXml .= '<col min="' . $idx . '" max="' . $idx . '" width="' . $w . '" customWidth="1"/>' . "\n";
    }
    $colsXml .= "</cols>\n";

    $sheetRows = [];
    // Row 1: Title
    $sheetRows[] = '<row r="1" ht="24" customHeight="1"><c r="A1" t="inlineStr" s="1"><is><t>'
        . export_xml_escape($title) . '</t></is></c></row>';
    // Row 2: Subtitle
    $sheetRows[] = '<row r="2" ht="18" customHeight="1"><c r="A2" t="inlineStr" s="2"><is><t>'
        . export_xml_escape($subtitle . ' | Generated: ' . date('Y-m-d H:i:s')) . '</t></is></c></row>';
    // Row 3: Blank
    $sheetRows[] = '<row r="3"/>';

    // Row 4: Table Headers
    $hdrCells = '';
    foreach ($headers as $i => $h) {
        $ref = export_xlsx_col_letter($i + 1) . '4';
        $hdrCells .= '<c r="' . $ref . '" t="inlineStr" s="3"><is><t>' . export_xml_escape($h) . '</t></is></c>';
    }
    $sheetRows[] = '<row r="4" ht="22" customHeight="1">' . $hdrCells . '</row>';

    // Data Rows (starting at row 5)
    $rowNum = 5;
    foreach ($rows as $row) {
        $cells = '';
        foreach ($headers as $i => $_) {
            $ref = export_xlsx_col_letter($i + 1) . $rowNum;
            $val = csv_safe_cell($row[$i] ?? '');
            $cells .= '<c r="' . $ref . '" t="inlineStr" s="4"><is><t xml:space="preserve">'
                . export_xml_escape($val) . '</t></is></c>';
        }
        $sheetRows[] = '<row r="' . $rowNum . '">' . $cells . '</row>';
        $rowNum++;
    }

    $lastRow = max(4, $rowNum - 1);
    $sheetXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"
        . '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        . '<sheetViews><sheetView workbookViewId="0"><pane ySplit="4" topLeftCell="A5" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
        . $colsXml
        . '<sheetData>' . implode("\n", $sheetRows) . '</sheetData>'
        . '<autoFilter ref="A4:' . $lastCol . $lastRow . '"/>'
        . '</worksheet>';

    $stylesXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"
        . '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        . '<fonts count="4">'
        . '<font><sz val="10"/><name val="Calibri"/></font>'
        . '<font><b/><sz val="13"/><color rgb="FF0F172A"/><name val="Calibri"/></font>'
        . '<font><sz val="9"/><color rgb="FF475569"/><name val="Calibri"/></font>'
        . '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        . '</fonts>'
        . '<fills count="3">'
        . '<fill><patternFill patternType="none"/></fill>'
        . '<fill><patternFill patternType="gray125"/></fill>'
        . '<fill><patternFill patternType="solid"><fgColor rgb="FF1E293B"/></patternFill></fill>'
        . '</fills>'
        . '<borders count="2">'
        . '<border><left/><right/><top/><bottom/><diagonal/></border>'
        . '<border><left style="thin"><color rgb="FFCBD5E1"/></left><right style="thin"><color rgb="FFCBD5E1"/></right><top style="thin"><color rgb="FFCBD5E1"/></top><bottom style="thin"><color rgb="FFCBD5E1"/></bottom><diagonal/></border>'
        . '</borders>'
        . '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        . '<cellXfs count="5">'
        . '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        . '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
        . '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
        . '<xf numFmtId="0" fontId="3" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>'
        . '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
        . '</cellXfs>'
        . '</styleSheet>';

    $contentTypesXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"
        . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        . '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        . '<Default Extension="xml" ContentType="application/xml"/>'
        . '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        . '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        . '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        . '</Types>';

    $rootRelsXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        . '</Relationships>';

    $workbookXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"
        . '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        . '<sheets><sheet name="Report" sheetId="1" r:id="rId1"/></sheets>'
        . '</workbook>';

    $workbookRelsXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        . '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        . '</Relationships>';

    return export_build_zip([
        '[Content_Types].xml'        => $contentTypesXml,
        '_rels/.rels'                => $rootRelsXml,
        'xl/workbook.xml'            => $workbookXml,
        'xl/_rels/workbook.xml.rels' => $workbookRelsXml,
        'xl/styles.xml'              => $stylesXml,
        'xl/worksheets/sheet1.xml'   => $sheetXml,
    ]);
}

/**
 * Packages an associative array of [path => content] into a standard ZIP archive.
 *
 * @param array<string, string> $files
 */
function export_build_zip(array $files): string
{
    $dataSection = '';
    $centralDir = '';
    $offset = 0;
    $count = 0;

    foreach ($files as $name => $content) {
        $crc = crc32($content);
        $uncLen = strlen($content);
        $compressed = gzdeflate($content, 6);
        if ($compressed === false) {
            $compressed = $content;
            $method = 0;
        } else {
            $method = 8;
        }
        $cmpLen = strlen($compressed);
        $nameLen = strlen($name);

        // Local file header (30 bytes + filename)
        $localHeader = pack(
            'VvvvvvVVVvv',
            0x04034B50, // signature
            20,         // version needed
            0x0800,     // UTF-8 filename flag
            $method,
            0,          // mod time
            0x5421,     // mod date
            $crc,
            $cmpLen,
            $uncLen,
            $nameLen,
            0           // extra len
        ) . $name;

        $dataSection .= $localHeader . $compressed;

        // Central directory header (46 bytes + filename)
        $centralDir .= pack(
            'VvvvvvvVVVvvvvvVV',
            0x02014B50, // signature
            20,         // version made by
            20,         // version needed
            0x0800,     // UTF-8 flag
            $method,
            0,          // mod time
            0x5421,     // mod date
            $crc,
            $cmpLen,
            $uncLen,
            $nameLen,
            0,          // extra len
            0,          // comment len
            0,          // disk number
            0,          // internal attrs
            0,          // external attrs
            $offset
        ) . $name;

        $offset += strlen($localHeader) + $cmpLen;
        $count++;
    }

    $eocd = pack(
        'VvvvvVVv',
        0x06054B50,
        0,
        0,
        $count,
        $count,
        strlen($centralDir),
        $offset,
        0
    );

    return $dataSection . $centralDir . $eocd;
}

/**
 * Converts UTF-8 text to WinAnsi/ISO-8859-1 and escapes PDF literal string characters.
 */
function export_pdf_text(mixed $value): string
{
    $str = (string) $value;
    $str = preg_replace('/\s+/u', ' ', trim($str)) ?? '';
    if (function_exists('iconv')) {
        $converted = @iconv('UTF-8', 'Windows-1252//TRANSLIT//IGNORE', $str);
        if ($converted !== false) {
            $str = $converted;
        }
    }
    $str = str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $str);
    return $str;
}

/**
 * Wraps text into lines fitting within `$maxWidthPt` for Helvetica at `$fontSize` pt.
 *
 * @return array<int, string>
 */
function export_pdf_wrap_lines(string $text, float $maxWidthPt, float $fontSize): array
{
    $clean = preg_replace('/\s+/u', ' ', trim($text)) ?? '';
    if ($clean === '') {
        return [''];
    }
    // Average character width for Helvetica is ~0.52 * fontSize
    $maxChars = max(4, (int) floor($maxWidthPt / ($fontSize * 0.53)));
    $words = explode(' ', $clean);
    $lines = [];
    $current = '';

    foreach ($words as $word) {
        if ($current === '') {
            while (mb_strlen($word) > $maxChars) {
                $lines[] = mb_substr($word, 0, $maxChars);
                $word = mb_substr($word, $maxChars);
            }
            $current = $word;
        } elseif (mb_strlen($current) + 1 + mb_strlen($word) <= $maxChars) {
            $current .= ' ' . $word;
        } else {
            $lines[] = $current;
            while (mb_strlen($word) > $maxChars) {
                $lines[] = mb_substr($word, 0, $maxChars);
                $word = mb_substr($word, $maxChars);
            }
            $current = $word;
        }
    }
    if ($current !== '') {
        $lines[] = $current;
    }
    return $lines;
}

/**
 * Builds a clean, multi-page Landscape A4 PDF 1.4 report in memory.
 *
 * @param array<int, string> $headers
 * @param array<int, array<int, mixed>> $rows
 * @param array<int, float> $colWeights
 */
function build_pdf_binary(
    string $title,
    string $subtitle,
    array $headers,
    array $rows,
    array $colWeights = []
): string {
    // A4 Landscape in points
    $pageW = 841.89;
    $pageH = 595.28;
    $marginX = 28.0;
    $marginTop = 28.0;
    $marginBottom = 34.0;
    $tableW = $pageW - (2 * $marginX);

    $colCount = max(1, count($headers));
    if (count($colWeights) !== $colCount) {
        $colWeights = array_fill(0, $colCount, 1.0);
    }
    $weightSum = max(0.01, array_sum($colWeights));
    $colWidths = [];
    foreach ($colWeights as $w) {
        $colWidths[] = ($w / $weightSum) * $tableW;
    }

    $headerFontSize = 8.0;
    $bodyFontSize = 7.5;
    $lineHeight = 10.5;
    $cellPadX = 4.0;
    $cellPadY = 4.0;

    // Pre-wrap header labels
    $wrappedHeaders = [];
    $headerMaxLines = 1;
    foreach ($headers as $i => $h) {
        $lines = export_pdf_wrap_lines((string) $h, max(16.0, $colWidths[$i] - 2 * $cellPadX), $headerFontSize);
        $wrappedHeaders[$i] = $lines;
        $headerMaxLines = max($headerMaxLines, count($lines));
    }
    $tableHeaderH = ($headerMaxLines * $lineHeight) + (2 * $cellPadY);

    $pagesContent = [];
    $curStream = '';
    $y = $pageH - $marginTop;

    $drawPageHeader = static function (bool $isFirstPage) use (
        &$curStream,
        &$y,
        $pageH,
        $pageW,
        $marginX,
        $marginTop,
        $tableW,
        $title,
        $subtitle
    ): void {
        $y = $pageH - $marginTop;
        if ($isFirstPage) {
            // Top dark accent bar
            $curStream .= "0.118 0.161 0.231 rg\n";
            $curStream .= sprintf("%.2F %.2F %.2F %.2F re f\n", $marginX, $y - 38, $tableW, 38);
            $curStream .= "1 1 1 rg\n";
            $curStream .= "BT /F2 12 Tf " . sprintf("%.2F %.2F Td (%s) Tj ET\n", $marginX + 10, $y - 16, export_pdf_text($title));
            $curStream .= "0.80 0.85 0.92 rg\n";
            $curStream .= "BT /F1 8 Tf " . sprintf("%.2F %.2F Td (%s) Tj ET\n", $marginX + 10, $y - 29, export_pdf_text($subtitle . ' | Generated: ' . date('M d, Y h:i A')));
            $y -= 48;
        } else {
            $curStream .= "0.28 0.33 0.41 rg\n";
            $curStream .= "BT /F2 9 Tf " . sprintf("%.2F %.2F Td (%s (continued)) Tj ET\n", $marginX, $y - 10, export_pdf_text($title));
            $y -= 20;
        }
    };

    $drawTableHeader = static function () use (
        &$curStream,
        &$y,
        $marginX,
        $tableW,
        $colWidths,
        $wrappedHeaders,
        $tableHeaderH,
        $headerFontSize,
        $lineHeight,
        $cellPadX,
        $cellPadY
    ): void {
        $curStream .= "0.118 0.161 0.231 rg\n";
        $curStream .= sprintf("%.2F %.2F %.2F %.2F re f\n", $marginX, $y - $tableHeaderH, $tableW, $tableHeaderH);
        $curStream .= "1 1 1 rg\n";
        $x = $marginX;
        foreach ($wrappedHeaders as $i => $lines) {
            $ty = $y - $cellPadY - $headerFontSize;
            foreach ($lines as $ln) {
                $curStream .= "BT /F2 {$headerFontSize} Tf " . sprintf("%.2F %.2F Td (%s) Tj ET\n", $x + $cellPadX, $ty, export_pdf_text($ln));
                $ty -= $lineHeight;
            }
            $x += $colWidths[$i];
        }
        $y -= $tableHeaderH;
    };

    $drawPageHeader(true);
    $drawTableHeader();

    if (empty($rows)) {
        $curStream .= "0.35 0.40 0.48 rg\n";
        $curStream .= "BT /F1 9 Tf " . sprintf("%.2F %.2F Td (No records matched the selected criteria.) Tj ET\n", $marginX + 8, $y - 18);
    } else {
        $rowIdx = 0;
        foreach ($rows as $row) {
            $wrappedCells = [];
            $maxLines = 1;
            foreach ($headers as $i => $_) {
                $cellText = (string) ($row[$i] ?? '');
                $lines = export_pdf_wrap_lines($cellText, max(16.0, $colWidths[$i] - 2 * $cellPadX), $bodyFontSize);
                $wrappedCells[$i] = $lines;
                $maxLines = max($maxLines, count($lines));
            }
            $rowH = ($maxLines * $lineHeight) + (2 * $cellPadY);

            if ($y - $rowH < $marginBottom) {
                $pagesContent[] = $curStream;
                $curStream = '';
                $drawPageHeader(false);
                $drawTableHeader();
            }

            // Alternating row background
            if ($rowIdx % 2 === 1) {
                $curStream .= "0.973 0.980 0.988 rg\n";
                $curStream .= sprintf("%.2F %.2F %.2F %.2F re f\n", $marginX, $y - $rowH, $tableW, $rowH);
            }

            // Row border
            $curStream .= "0.80 0.84 0.88 RG 0.4 w\n";
            $curStream .= sprintf("%.2F %.2F %.2F %.2F re S\n", $marginX, $y - $rowH, $tableW, $rowH);

            // Cell text
            $curStream .= "0.06 0.09 0.16 rg\n";
            $x = $marginX;
            foreach ($wrappedCells as $i => $lines) {
                $ty = $y - $cellPadY - $bodyFontSize;
                foreach ($lines as $ln) {
                    $curStream .= "BT /F1 {$bodyFontSize} Tf " . sprintf("%.2F %.2F Td (%s) Tj ET\n", $x + $cellPadX, $ty, export_pdf_text($ln));
                    $ty -= $lineHeight;
                }
                $x += $colWidths[$i];
            }

            $y -= $rowH;
            $rowIdx++;
        }
    }
    $pagesContent[] = $curStream;

    // Add page footers
    $totalPages = count($pagesContent);
    for ($p = 0; $p < $totalPages; $p++) {
        $footer = "\n0.40 0.45 0.52 rg\n";
        $footer .= "BT /F1 7.5 Tf " . sprintf("%.2F 18 Td (SecureDocs Confidential Export) Tj ET\n", $marginX);
        $pageLabel = sprintf('Page %d of %d', $p + 1, $totalPages);
        $footer .= "BT /F1 7.5 Tf " . sprintf("%.2F 18 Td (%s) Tj ET\n", $pageW - $marginX - 52, export_pdf_text($pageLabel));
        $pagesContent[$p] .= $footer;
    }

    // Assemble PDF objects
    $objects = [];
    $objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
    $objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
    $objects[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>";

    $pageObjIds = [];
    $nextId = 5;
    foreach ($pagesContent as $stream) {
        $pageId = $nextId++;
        $contentId = $nextId++;
        $pageObjIds[] = $pageId;

        $objects[$pageId] = sprintf(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2F %.2F] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
            $pageW,
            $pageH,
            $contentId
        );
        $objects[$contentId] = "<< /Length " . strlen($stream) . " >>\nstream\n" . $stream . "\nendstream";
    }

    $kids = implode(' ', array_map(static fn(int $id): string => $id . ' 0 R', $pageObjIds));
    $objects[2] = "<< /Type /Pages /Kids [ {$kids} ] /Count " . count($pageObjIds) . " >>";
    ksort($objects);

    $pdf = "%PDF-1.4\n";
    $offsets = [0 => 0];
    foreach ($objects as $id => $body) {
        $offsets[$id] = strlen($pdf);
        $pdf .= "{$id} 0 obj\n{$body}\nendobj\n";
    }

    $xrefOffset = strlen($pdf);
    $objCount = count($objects) + 1;
    $pdf .= "xref\n0 {$objCount}\n";
    $pdf .= "0000000000 65535 f \n";
    for ($i = 1; $i < $objCount; $i++) {
        $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
    }
    $pdf .= "trailer\n<< /Size {$objCount} /Root 1 0 R >>\nstartxref\n{$xrefOffset}\n%%EOF";

    return $pdf;
}
