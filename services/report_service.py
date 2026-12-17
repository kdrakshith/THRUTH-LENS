import os
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image as RLImage, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    """Adds Page X of Y and confidentiality footer to all pages."""
    def __init__(self, *args, **kwargs):
        super(NumberedCanvas, self).__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))
        
        # Header line
        self.drawString(54, 755, "TruthLens Digital Forensic Analysis Report")
        self.drawRightString(558, 755, "CONFIDENTIAL / FORENSIC RECORD")
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(54, 750, 558, 750)

        # Footer
        self.line(54, 45, 558, 45)
        self.drawString(54, 33, f"TruthLens Automated Forensic System | Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        self.drawRightString(558, 33, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


class ReportService:
    """Generates publication-quality PDF Forensic Examination Reports using ReportLab."""

    @staticmethod
    def generate_pdf_report(analysis_record, output_pdf_path):
        """
        Builds a comprehensive PDF forensic investigation dossier for analysis_record.
        """
        os.makedirs(os.path.dirname(output_pdf_path), exist_ok=True)
        doc = SimpleDocTemplate(
            output_pdf_path,
            pagesize=letter,
            leftMargin=54,
            rightMargin=54,
            topMargin=54,
            bottomMargin=54
        )

        styles = getSampleStyleSheet()

        # Custom Palette & Typography
        title_style = ParagraphStyle(
            'DocTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=22,
            leading=26,
            textColor=colors.HexColor("#0f172a")
        )
        subtitle_style = ParagraphStyle(
            'DocSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#475569")
        )
        h2_style = ParagraphStyle(
            'SectionH2',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#1e293b"),
            spaceBefore=14,
            spaceAfter=6
        )
        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#334155")
        )
        code_style = ParagraphStyle(
            'ReportCode',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#0f172a")
        )
        badge_style = ParagraphStyle(
            'ReportBadge',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=11,
            leading=14,
            alignment=1, # Center
            textColor=colors.white
        )

        story = []

        # -------------------------------------------------------------
        # Title & Document Header
        # -------------------------------------------------------------
        story.append(Paragraph("TruthLens Forensics Dossier", title_style))
        story.append(Paragraph(
            f"Case Reference: <b>{analysis_record.get('analysis_id')}</b> | "
            f"Exam Date: <b>{analysis_record.get('created_at', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</b>",
            subtitle_style
        ))
        story.append(Spacer(1, 10))

        # -------------------------------------------------------------
        # Executive Verdict Banner
        # -------------------------------------------------------------
        verdict = analysis_record.get('verdict', 'INCONCLUSIVE')
        badge_color = colors.HexColor("#2563eb") # blue
        if 'AUTHENTIC' in verdict or 'CLEAN' in verdict:
            badge_color = colors.HexColor("#059669") # green
        elif 'MODIFIED' in verdict or 'TAMPERED' in verdict:
            badge_color = colors.HexColor("#dc2626") # red
        elif 'SUSPICIOUS' in verdict:
            badge_color = colors.HexColor("#d97706") # amber

        verdict_table_data = [
            [
                Paragraph(f"FINAL FORENSIC VERDICT: <b>{verdict.replace('_', ' ')}</b>", badge_style),
                Paragraph(f"Confidence: <b>{analysis_record.get('confidence_rating', 'Moderate')}</b>", badge_style)
            ]
        ]
        verdict_table = Table(verdict_table_data, colWidths=[350, 150])
        verdict_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), badge_color),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('ROUNDEDCORNERS', [4, 4, 4, 4]),
        ]))
        story.append(verdict_table)
        story.append(Spacer(1, 8))

        # Summary paragraph
        story.append(Paragraph(f"<b>Summary Finding:</b> {analysis_record.get('verdict_summary', 'Analysis completed.')}", body_style))
        story.append(Spacer(1, 12))

        # -------------------------------------------------------------
        # 1. Target Evidence Specifications
        # -------------------------------------------------------------
        story.append(Paragraph("1. Evidence File Specifications & Integrity Hashes", h2_style))
        
        findings = analysis_record.get('findings', {}) or {}
        reg_img = analysis_record.get('registered_image')
        reg_id_str = reg_img.get('image_id', 'N/A') if isinstance(reg_img, dict) else 'N/A'

        reg_status_html = (
            f"<font color='green'><b>Scenario A: REGISTERED ORIGINAL IDENTIFIED ({reg_id_str})</b></font>"
            if analysis_record.get('is_registered_match') and reg_img else
            "<font color='#d97706'><b>Scenario B: UNREGISTERED IMAGE (Independent Forensic Examination)</b></font>"
        )

        file_table_data = [
            [Paragraph("<b>Target File Name</b>", body_style), Paragraph(analysis_record.get('query_filename', 'N/A'), body_style)],
            [Paragraph("<b>Query SHA-256 Hash</b>", body_style), Paragraph(f"<code>{analysis_record.get('query_sha256', 'N/A')}</code>", code_style)],
        ]
        if analysis_record.get('is_registered_match') and reg_img and not analysis_record.get('sha256_match'):
            if 'COMPRESSED' in verdict:
                file_table_data.append([
                    Paragraph("<b>Original Vault SHA-256</b>", body_style),
                    Paragraph(f"<code>{reg_img.get('sha256_hash', 'N/A')}</code><br/><font color='#0284c7'><b>NOTICE: Compression / Format Re-encoding (Watermark Intact)</b></font>", code_style)
                ])
            else:
                file_table_data.append([
                    Paragraph("<b>Original Vault SHA-256</b>", body_style),
                    Paragraph(f"<code>{reg_img.get('sha256_hash', 'N/A')}</code><br/><font color='#dc2626'><b>ALERT: Hash Alteration Confirmed (Cryptographic Mismatch)</b></font>", code_style)
                ])
        file_table_data.extend([
            [Paragraph("<b>Perceptual Hash (pHash)</b>", body_style), Paragraph(f"<code>{analysis_record.get('query_phash', 'N/A')}</code>", code_style)],
            [Paragraph("<b>Registration Status</b>", body_style), Paragraph(reg_status_html, body_style)],
            [Paragraph("<b>Cryptographic Hash Match</b>", body_style), Paragraph(
                "<font color='green'><b>EXACT SHA-256 MATCH (100% Bit-Identical to Registered Asset)</b></font>" 
                if analysis_record.get('sha256_match') else 
                "<font color='#0284c7'><b>Format Difference (Watermark Intact)</b></font>" if 'COMPRESSED' in verdict else
                "<font color='#dc2626'><b>No Exact SHA-256 Match (File Modified or Unregistered)</b></font>", 
                body_style
            )],
            [Paragraph("<b>Perceptual Similarity</b>", body_style), Paragraph(
                f"<b>{analysis_record.get('phash_similarity', 0.0)}%</b> similarity to candidate database records", 
                body_style
            )]
        ])

        file_table = Table(file_table_data, colWidths=[150, 350])
        file_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(file_table)
        story.append(Spacer(1, 12))

        # -------------------------------------------------------------
        # 2. Deep Learning Digital Watermarking Verification
        # -------------------------------------------------------------
        story.append(Paragraph("2. Deep Learning Digital Watermark Authentication", h2_style))
        wm_detected = analysis_record.get('watermark_detected', False)
        wm_conf = analysis_record.get('watermark_confidence', 0.0)
        extracted_p = analysis_record.get('extracted_payload', 'None')

        wm_table_data = [
            [Paragraph("<b>DL Watermark Detected</b>", body_style), Paragraph(
                "<font color='green'><b>YES - Valid Embedded Watermark Recovered</b></font>" if wm_detected else "<font color='#64748b'>No Valid Watermark Detected</font>", body_style
            )],
            [Paragraph("<b>Extraction Bit Confidence</b>", body_style), Paragraph(f"<b>{wm_conf}%</b>", body_style)],
            [Paragraph("<b>Recovered Bit Payload (64-bit)</b>", body_style), Paragraph(f"<code>{extracted_p}</code>", code_style)],
        ]
        if reg_img:
            wm_table_data.append([
                Paragraph("<b>Expected Payload</b>", body_style),
                Paragraph(f"<code>{reg_img.get('watermark_payload', 'N/A')}</code>", code_style)
            ])

        wm_table = Table(wm_table_data, colWidths=[150, 350])
        wm_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(wm_table)
        story.append(Spacer(1, 12))

        # -------------------------------------------------------------
        # 3. Metadata & EXIF Analysis
        # -------------------------------------------------------------
        story.append(Paragraph("3. Metadata & Software Provenance Findings", h2_style))
        meta = findings.get('metadata', {})
        camera_text = meta.get('camera_display') or (
            meta.get('camera_make', 'N/A')
            if meta.get('camera_model') == meta.get('camera_make')
            else f"{meta.get('camera_make', 'N/A')} {meta.get('camera_model', '')}".strip()
        )
        meta_table_data = [
            [Paragraph("<b>Camera Make & Model</b>", body_style), Paragraph(camera_text, body_style)],
            [Paragraph("<b>Capture Timestamp</b>", body_style), Paragraph(str(meta.get('date_time', 'N/A')), body_style)],
            [Paragraph("<b>Software Signatures</b>", body_style), Paragraph(
                f"<font color='#dc2626'><b>{meta.get('software_name')} (Editing Application Detected)</b></font>"
                if meta.get('editing_software_detected') else
                f"{meta.get('software_name', 'None detected (Clean or Stripped)')}",
                body_style
            )],
            [Paragraph("<b>Timestamp Inconsistency</b>", body_style), Paragraph(
                "<font color='#dc2626'><b>Flagged: Modified Date differs from Original Capture Date</b></font>"
                if meta.get('timestamp_mismatch') else "No timestamp discrepancies detected",
                body_style
            )]
        ]
        meta_table = Table(meta_table_data, colWidths=[150, 350])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor("#f8fafc")),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 12))

        # -------------------------------------------------------------
        # 4. Multi-Modal Forensic Analysis Suite & Heatmaps
        # -------------------------------------------------------------
        story.append(Paragraph("4. Multi-Modal Forensic Analysis & Heatmaps", h2_style))
        
        # Grid of forensic heatmap images (ELA, Noise, CopyMove, AI)
        ela_data = findings.get('ela') or {}
        noise_data = findings.get('noise') or {}
        copymove_data = findings.get('copymove') or {}
        ai_data = findings.get('ai') or {}
        comp_data = findings.get('comparison') or {}

        ela_img_path = ela_data.get('image_path')
        noise_img_path = noise_data.get('image_path')
        copymove_img_path = copymove_data.get('image_path')
        ai_img_path = ai_data.get('heatmap_path')
        diff_img_path = comp_data.get('diff_image_path')

        def make_safe_image(img_path, width=230, height=140):
            if img_path and os.path.exists(img_path):
                try:
                    return RLImage(img_path, width=width, height=height)
                except Exception:
                    pass
            return Paragraph("<i>Visual not generated or unavailable</i>", body_style)

        # Row 1: ELA and Noise
        heatmaps_data = [
            [
                Paragraph("<b>Error Level Analysis (ELA)</b><br/><font color='#64748b' size='7'>Compression anomaly score: " + str(analysis_record.get('ela_anomaly_score', 0)) + "/100</font>", body_style),
                Paragraph("<b>Noise Inconsistency Analysis</b><br/><font color='#64748b' size='7'>Regional variance score: " + str(analysis_record.get('noise_inconsistency_score', 0)) + "/100</font>", body_style)
            ],
            [
                make_safe_image(ela_img_path),
                make_safe_image(noise_img_path)
            ],
            [
                Paragraph("<b>Copy-Move Forgery Detection</b><br/><font color='#64748b' size='7'>Cloned pairs detected: " + str(analysis_record.get('copymove_count', 0)) + "</font>", body_style),
                Paragraph("<b>AI Splicing & Spectral Analysis</b><br/><font color='#64748b' size='7'>Neural anomaly score: " + str(analysis_record.get('ai_manipulation_score', 0)) + "/100</font>", body_style)
            ],
            [
                make_safe_image(copymove_img_path),
                make_safe_image(ai_img_path)
            ]
        ]

        if diff_img_path and os.path.exists(diff_img_path):
            heatmaps_data.extend([
                [
                    Paragraph("<b>Original vs Query Difference Map</b><br/><font color='#64748b' size='7'>SSIM: " + str(analysis_record.get('ssim_score', 'N/A')) + "</font>", body_style),
                    Paragraph("<b>Visual Explanation</b>", body_style)
                ],
                [
                    make_safe_image(diff_img_path),
                    Paragraph(f"Highlights pixels with structural variance between registered original and target. Altered pixel density: {comp_data.get('altered_percentage', 0)}%.", body_style)
                ]
            ])

        heat_table = Table(heatmaps_data, colWidths=[250, 250])
        heat_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('BACKGROUND', (0, 0), (1, 0), colors.HexColor("#f8fafc")),
            ('BACKGROUND', (0, 2), (1, 2), colors.HexColor("#f8fafc")),
        ]))
        story.append(heat_table)
        story.append(Spacer(1, 14))

        # -------------------------------------------------------------
        # 5. Technical Limitations & Disclaimer
        # -------------------------------------------------------------
        story.append(Paragraph("5. Forensic Methodology Disclosure & Technical Limitations", h2_style))
        disclaimer_text = (
            "<b>Forensic Principles:</b> TruthLens employs algorithmic techniques including JPEG error level analysis, "
            "spatial sensor noise extraction, feature matching, and convolutional frequency analysis. "
            "An image is <b>never classified as fake simply because it is absent from the registration database</b>. "
            "Visual artifacts may occasionally arise from legitimate operations such as high-ratio platform compression "
            "(e.g., WhatsApp, Instagram), format trans-coding, or extreme lens distortion. "
            "This report is intended for forensic review, academic evaluation, and preliminary investigative verification."
        )
        story.append(Paragraph(disclaimer_text, subtitle_style))
        story.append(Spacer(1, 14))

        # Build document with custom canvas
        doc.build(story, canvasmaker=NumberedCanvas)
        return output_pdf_path
