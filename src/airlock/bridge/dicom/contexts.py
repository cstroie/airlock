"""Storage SOP classes and transfer syntaxes the bridge accepts as C-STORE SCP during C-GET.

C-GET returns instances on the same association, so every storage class must be proposed
up front, with SCP/SCU role selection: at most 127 classes next to the C-GET model
(ADR 0016). The list covers a paediatric radiology department; add private or rare classes
seen in the PACS with ``AIRLOCK_PACS_EXTRA_SOP_CLASSES``.
"""

from __future__ import annotations

from pydicom.uid import (
    JPEG2000,
    UID,
    DeflatedExplicitVRLittleEndian,
    ExplicitVRLittleEndian,
    ImplicitVRLittleEndian,
    JPEG2000Lossless,
    JPEGBaseline8Bit,
    JPEGExtended12Bit,
    JPEGLosslessSV1,
    JPEGLSLossless,
    JPEGLSNearLossless,
    RLELossless,
)
from pynetdicom import sop_class

# Originals are kept as the PACS stores them, so compressed syntaxes are accepted too.
TRANSFER_SYNTAXES: list[UID] = [
    ExplicitVRLittleEndian,
    ImplicitVRLittleEndian,
    DeflatedExplicitVRLittleEndian,
    JPEGLosslessSV1,
    JPEGLSLossless,
    JPEG2000Lossless,
    RLELossless,
    JPEGBaseline8Bit,
    JPEGExtended12Bit,
    JPEGLSNearLossless,
    JPEG2000,
]

_STORAGE_NAMES = [
    # CT, MR
    "CTImageStorage",
    "EnhancedCTImageStorage",
    "MRImageStorage",
    "EnhancedMRImageStorage",
    "EnhancedMRColorImageStorage",
    "MRSpectroscopyStorage",
    # Radiography, fluoroscopy, angiography
    "ComputedRadiographyImageStorage",
    "DigitalXRayImageStorageForPresentation",
    "DigitalXRayImageStorageForProcessing",
    "DigitalIntraOralXRayImageStorageForPresentation",
    "XRayAngiographicImageStorage",
    "EnhancedXAImageStorage",
    "XRayRadiofluoroscopicImageStorage",
    "EnhancedXRFImageStorage",
    "XRay3DAngiographicImageStorage",
    # Ultrasound
    "UltrasoundImageStorage",
    "UltrasoundMultiFrameImageStorage",
    "EnhancedUSVolumeStorage",
    # Nuclear medicine, PET
    "NuclearMedicineImageStorage",
    "PositronEmissionTomographyImageStorage",
    "EnhancedPETImageStorage",
    # Secondary capture, photographs
    "SecondaryCaptureImageStorage",
    "MultiFrameSingleBitSecondaryCaptureImageStorage",
    "MultiFrameGrayscaleByteSecondaryCaptureImageStorage",
    "MultiFrameGrayscaleWordSecondaryCaptureImageStorage",
    "MultiFrameTrueColorSecondaryCaptureImageStorage",
    "VLPhotographicImageStorage",
    # Documents, structured reports, presentation states
    "EncapsulatedPDFStorage",
    "BasicTextSRStorage",
    "EnhancedSRStorage",
    "ComprehensiveSRStorage",
    "Comprehensive3DSRStorage",
    "XRayRadiationDoseSRStorage",
    "KeyObjectSelectionDocumentStorage",
    "GrayscaleSoftcopyPresentationStateStorage",
    "ColorSoftcopyPresentationStateStorage",
    # Vendor raw data that is often part of CT/MR studies
    "RawDataStorage",
]

STORAGE_SOP_CLASSES: list[UID] = [UID(getattr(sop_class, name)) for name in _STORAGE_NAMES]

MAX_STORAGE_CONTEXTS = 127  # 128 presentation contexts per association, minus the C-GET model


def storage_classes(extra: list[str] | None = None) -> list[UID]:
    classes = list(dict.fromkeys([*STORAGE_SOP_CLASSES, *(UID(u) for u in extra or [])]))
    if len(classes) > MAX_STORAGE_CONTEXTS:
        raise ValueError(f"{len(classes)} storage classes; at most {MAX_STORAGE_CONTEXTS} fit next to C-GET")
    return classes
