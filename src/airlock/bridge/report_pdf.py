"""The radiology report as released to the patient: Hipocrate's validated text, as PDF (SPEC D92).

Hipocrate keeps reports as plain text with a *validated* flag and produces no PDF. The bridge
renders a plain A4 document that says what it is: a copy of the validated report in the HIS,
with the patient, the exam and the request it belongs to. Text is set as-is (no markup), in
a Unicode font so Romanian diacritics survive.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fpdf import FPDF

from airlock.bridge.hippo import Exam, PatientInfo

TITLE = "Rezultat investigație imagistică"
NOTICE = (
    "Copie a raportului validat în sistemul informatic al spitalului (Hipocrate), "
    "generată automat pentru eliberarea către pacient."
)


def render(patient: PatientInfo, exam: Exam, *, header: str, font: Path) -> bytes:
    if exam.report_status != "final":
        raise ValueError("only a validated report is released")
    pdf = FPDF(format="A4")
    pdf.set_margins(20, 18, 20)
    pdf.set_auto_page_break(True, margin=18)
    pdf.add_font("body", "", str(font))
    pdf.set_title(f"{TITLE} - {exam.title}"[:120])
    pdf.set_creator("Airlock")
    pdf.set_creation_date(datetime.now().astimezone())
    pdf.add_page()

    def line(text: str, size: float = 10, gap: float = 1.5) -> None:
        pdf.set_font("body", size=size)
        pdf.multi_cell(0, size * 0.5, text, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(gap)

    if header:
        line(header, 11)
    line(TITLE, 15, 3)
    born = patient.birth_date.strftime("%d.%m.%Y")
    line(f"Pacient: {patient.display_name}, născut(ă) {born}", 10, 0.5)
    when = exam.performed or exam.ordered
    line(f"Investigație: {exam.title}", 10, 0.5)
    line(f"Data: {when.strftime('%d.%m.%Y')}    Cerere nr. {exam.request_id}", 10, 4)
    for r in exam.reports:
        if not r.text.strip():
            continue
        if r.label and r.label.strip() != exam.title.strip():
            line(r.label, 11, 2)
        line(r.text.strip().replace("**", ""), 10, 1.5)
        if r.validated_at:
            signed = f"Validat de {r.validator}, " if r.validator else "Validat "
            line(f"{signed}{r.validated_at.strftime('%d.%m.%Y %H:%M')}", 9, 4)
    pdf.set_draw_color(160)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(2)
    line(NOTICE, 8, 0)
    return bytes(pdf.output())
