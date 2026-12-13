// AU-VigilGraph graph constraints. Applied idempotently by the backend at startup
// (app.layer2_graph.neo4j_client.apply_constraints). One node per canonical key per label.
// ShadowAsset is an overlay label on an existing asset node, so it has no constraint of its own.

CREATE CONSTRAINT organisation_key IF NOT EXISTS FOR (n:Organisation) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT rootdomain_key IF NOT EXISTS FOR (n:RootDomain) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT subdomain_key IF NOT EXISTS FOR (n:Subdomain) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT ipaddress_key IF NOT EXISTS FOR (n:IPAddress) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT asn_key IF NOT EXISTS FOR (n:ASN) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT cloudasset_key IF NOT EXISTS FOR (n:CloudAsset) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT apiendpoint_key IF NOT EXISTS FOR (n:APIEndpoint) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT technology_key IF NOT EXISTS FOR (n:Technology) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT vulnerability_key IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT tlscertificate_key IF NOT EXISTS FOR (n:TLSCertificate) REQUIRE n.key IS UNIQUE;
CREATE CONSTRAINT thirdpartyvendor_key IF NOT EXISTS FOR (n:ThirdPartyVendor) REQUIRE n.key IS UNIQUE;

// Lookups used by drift and dashboard queries.
CREATE INDEX subdomain_last_seen IF NOT EXISTS FOR (n:Subdomain) ON (n.last_seen);
CREATE INDEX vulnerability_kev IF NOT EXISTS FOR (n:Vulnerability) ON (n.kev);
