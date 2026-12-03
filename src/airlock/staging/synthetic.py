"""A deterministic roster of fictional patients, parents and studies.

Hospital keys start with ``SYN`` and phone numbers use the unassigned ``+40 700 000`` range,
so synthetic records are recognisable wherever they appear. The same seed and date give
the same roster on every host: the bridge's stand-ins and the testers' printout agree.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import date, timedelta

CNP_WEIGHTS = (2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9)
FAMILY = (
    "Popescu",
    "Ionescu",
    "Marinescu",
    "Stan",
    "Dumitru",
    "Constantin",
    "Georgescu",
    "Matei",
    "Radu",
    "Munteanu",
    "Kovács",
    "Szabó",
    "Tóth",
    "Nagy",
    "Lungu",
    "Petrescu",
    "Moldovan",
    "Șerban",
    "Ilie",
    "Dobre",
)
GIVEN_M = ("Andrei", "Matei", "Ion", "Mihai", "David", "Luca", "Ștefan", "Bence", "Vlad", "Tudor")
GIVEN_F = ("Ana", "Maria", "Ioana", "Elena", "Sofia", "Irina", "Réka", "Daria", "Alexandra", "Teodora")
DESCRIPTIONS = {
    "CT": ("CT craniu nativ", "CT torace", "CT abdomen și pelvis"),
    "MR": ("IRM cerebral", "IRM coloană lombară", "IRM genunchi"),
    "US": ("Ecografie abdominală", "Ecografie de șold", "Ecografie transfontanelară"),
}
SAMPLES = {"CT": ("ct",), "MR": ("mr", "overlay"), "US": ("rgb_color", "palette_color", "jpeg2k")}


@dataclass(frozen=True, slots=True)
class Study:
    uid: str
    accession: str
    when: date
    modality: str
    description: str
    sample: str  # pydicom example the pixels come from
    instances: int
    report: str  # none | preliminary | final
    order_done: bool


@dataclass(frozen=True, slots=True)
class Parent:
    family: str
    given: str
    phone: str
    relation: str  # mother | father


@dataclass(frozen=True, slots=True)
class Patient:
    key: str
    family: str
    given: str
    birth: date
    sex: str  # M | F
    cnp: str
    parent: Parent | None
    studies: list[Study] = field(default_factory=list)

    @property
    def display(self) -> str:
        return f"{self.given} {self.family}"

    def age(self, today: date) -> int:
        return today.year - self.birth.year - ((today.month, today.day) < (self.birth.month, self.birth.day))


def cnp_check(first12: str) -> str:
    total = sum(int(d) * w for d, w in zip(first12, CNP_WEIGHTS, strict=True)) % 11
    return first12 + str(1 if total == 10 else total)


def make_cnp(birth: date, sex: str, county: int, serial: int) -> str:
    century = {19: (1, 2), 20: (5, 6)}[birth.year // 100]
    s = century[0] if sex == "M" else century[1]
    return cnp_check(f"{s}{birth:%y%m%d}{county:02d}{serial:03d}")


def _uid(rng: random.Random) -> str:
    return f"2.25.{uuid.UUID(int=rng.getrandbits(128), version=4).int}"


def _birth(rng: random.Random, today: date, low: int, high: int) -> date:
    """A birth date for an age in [low, high]."""
    start = date(today.year - high - 1, today.month, 1) + timedelta(days=40)
    end = date(today.year - low, today.month, 1) - timedelta(days=40)
    return start + timedelta(days=rng.randrange(max(1, (end - start).days)))


def roster(count: int = 24, *, seed: int = 1, today: date | None = None) -> list[Patient]:
    today = today or date.today()
    rng = random.Random(seed)  # noqa: S311 - reproducible fiction, not secrets
    out: list[Patient] = []
    accession = 0
    for n in range(1, count + 1):
        roll = rng.random()
        ages = (0, 15) if roll < 0.6 else (16, 17) if roll < 0.75 else (18, 80)
        sex = rng.choice("MF")
        family = rng.choice(FAMILY)
        given = rng.choice(GIVEN_M if sex == "M" else GIVEN_F)
        birth = _birth(rng, today, *ages)
        parent = None
        if ages[1] < 18:
            relation = rng.choice(("mother", "father"))
            parent = Parent(
                family=family,
                given=rng.choice(GIVEN_F if relation == "mother" else GIVEN_M),
                phone=f"+40700000{n:03d}",
                relation=relation,
            )
        studies = []
        for k in range(rng.randint(1, 3)):
            modality = rng.choice(("CT", "MR", "US", "US"))
            # the first study of every fourth patient is older than the five-year window
            back = 6 * 365 + rng.randrange(200) if k == 0 and n % 4 == 0 else rng.randrange(5, 4 * 365)
            when = max(birth + timedelta(days=2), today - timedelta(days=back))
            accession += 1
            studies.append(
                Study(
                    uid=_uid(rng),
                    accession=f"S{when:%y}-{accession:06d}",
                    when=when,
                    modality=modality,
                    description=rng.choice(DESCRIPTIONS[modality]),
                    sample=rng.choice(SAMPLES[modality]),
                    instances=rng.randint(1, 4),
                    report=rng.choices(("final", "preliminary", "none"), (70, 15, 15))[0],
                    order_done=rng.random() > 0.05,
                )
            )
        out.append(
            Patient(
                key=f"SYN{n:07d}",
                family=family,
                given=given,
                birth=birth,
                sex=sex,
                cnp=make_cnp(birth, sex, county=40, serial=n),
                parent=parent,
                studies=sorted(studies, key=lambda s: s.when),
            )
        )
    return out


def report_pdf(patient: Patient, study: Study) -> bytes:
    """A one-page PDF saying what it is; enough for the report gate and the download pack."""
    lines = [
        "SYNTHETIC REPORT - NOT A MEDICAL DOCUMENT",
        f"Patient: {_ascii(patient.display)} ({patient.key})",
        f"Study: {_ascii(study.description)}, {study.when.isoformat()}, accession {study.accession}",
        "Findings: none. This record exists only on the staging system.",
    ]
    text = "BT /F1 11 Tf 56 780 Td 16 TL " + " ".join(f"({_pdf_escape(t)}) Tj T*" for t in lines) + " ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >>"
        b" /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(text), text.encode()),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(out)


def _ascii(text: str) -> str:
    import unicodedata

    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
