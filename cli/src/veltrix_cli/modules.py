"""The intelligence domains of VELTRIX OSINT. A module is available once a plugin provides it."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Module:
    name: str
    title: str
    description: str


MODULES: tuple[Module, ...] = (
    Module("people", "People intelligence", "Public pseudonyms, digital presence, identifier correlation, homonyms."),
    Module("domain", "Domain intelligence", "DNS, registration (RDAP), passive subdomains, TLS certificates."),
    Module("ip", "IP intelligence", "ASN, reverse DNS, approximate geolocation, reputation."),
    Module("email", "Email intelligence", "Syntax, MX, SPF, DKIM, DMARC, documented exposure."),
    Module("social", "Social intelligence", "Public profiles and posts, careful identity correlation."),
    Module("image", "Image intelligence", "EXIF, metadata, perceptual hashes, provenance."),
    Module("document", "Document intelligence", "PDF, DOCX, XLSX metadata and properties."),
    Module("threat", "Threat intelligence", "IOCs, public threat feeds, indicator reputation."),
    Module("technology", "Technology intelligence", "Passive detection of web technologies."),
    Module("geo", "Geo intelligence", "Coordinates found in metadata, geographic context."),
    Module("relationship", "Relationship intelligence", "Entity graph and relationship correlation."),
    Module("reporting", "Intelligence reporting", "JSON, HTML and PDF reports from stored data."),
)


def find(name: str) -> Module | None:
    return next((m for m in MODULES if m.name == name), None)
