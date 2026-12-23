"""The intelligence domains of VELTRIX OSINT.

A collection module is available once a plugin provides it; an analysis module (relations,
reports) is provided by a built-in command that works on the stored data.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Module:
    name: str
    title: str
    description: str
    command: str | None = None  # built-in command providing the module, for analysis modules


MODULES: tuple[Module, ...] = (
    Module("people", "People intelligence", "Public pseudonyms, digital presence, identifier correlation, homonyms."),
    Module("domain", "Domain intelligence", "DNS, registration (RDAP), passive subdomains, TLS certificates."),
    Module("ip", "IP intelligence", "ASN, reverse DNS, approximate geolocation, reputation."),
    Module("email", "Email intelligence", "Syntax, MX, SPF, DKIM, DMARC, documented exposure."),
    Module(
        "social", "Social intelligence", "Links declared on public accounts, careful identity correlation, no posts."
    ),
    Module("image", "Image intelligence", "EXIF, metadata, perceptual hashes, provenance."),
    Module("document", "Document intelligence", "PDF, DOCX, XLSX, PPTX metadata and properties."),
    Module("threat", "Threat intelligence", "IOCs, public threat feeds, indicator reputation."),
    Module("technology", "Technology intelligence", "Passive detection of web technologies."),
    Module("geo", "Geo intelligence", "Coordinates found in metadata, geographic context."),
    Module(
        "relationship",
        "Relationship intelligence",
        "Entity graph and relationship correlation.",
        "veltrix relations",
    ),
    Module(
        "reporting", "Intelligence reporting", "JSON, Markdown and HTML reports from stored data.", "veltrix report"
    ),
)


def find(name: str) -> Module | None:
    return next((m for m in MODULES if m.name == name), None)
