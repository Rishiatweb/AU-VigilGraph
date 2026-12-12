from typing import Literal


NodeLabel = Literal[
    "Organisation", "RootDomain", "Subdomain", "IPAddress", "ASN", "CloudAsset",
    "APIEndpoint", "Technology", "Vulnerability", "TLSCertificate",
    "ThirdPartyVendor", "ShadowAsset",
]
