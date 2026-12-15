# @digitalbazaar/oid4-client Changelog

## 6.0.0 - 2026-12-dd

### Changed
- **BREAKING**: `credentialMatches()` now requires a credential's `type`,
  at any depth, to include every type from the query, in any order.
  Previously, any one shared type matched. Since DCQL and Presentation
  Exchange queries are converted to `QueryByExample` before matching, a
  Presentation Exchange `enum` on `type` now also requires every value.
  `@context` matching (ordered prefix) is unchanged.
- **BREAKING**: Converting a `QueryByExample` query to DCQL writes one claim
  per `type` value (`{path: ['type', null], values: [<type>]}`) instead of
  one claim with every value. Converting DCQL to `QueryByExample` combines
  the values of every `['type', null]` claim, so each one is required;
  previously only the last such claim was kept.
- **BREAKING**: Convert DCQL and Presentation Exchange "one of" expressions
  to alternative VPR groups: each DCQL claim set (`claim_sets`), each value of
  a DCQL `type` claim with several `values` (added to the types of the
  single-value `type` claims, which are all required), and each input
  descriptor that a Presentation Exchange `submission_requirements` rule
  `pick` with `count: 1` allows. A `rule: 'all'` requirement requires every
  input descriptor in its group. Other submission requirements are ignored as
  before, or throw a `NotSupportedError` in strict mode, which no longer
  rejects every submission requirement. A conversion that would produce more
  than 20 groups throws a `NotSupportedError`. `dcql.toJsonPointerMap()`
  returns a `Set` of maps when there are several alternatives, which
  `credentialMatches()` accepts, and throws a `NotSupportedError` for more
  than 20 combinations of `type` claim values. An empty claim set, or an
  unknown ID in `claim_sets` or `credential_sets`, throws a `DataError`.

### Fixed
- Require every DCQL credential set when converting a DCQL query to VPR
  groups. Each combination of one option from every required set now becomes
  a group. Before, every option of every set became its own group, so
  credential sets were treated as alternatives. Optional credential sets
  (`required: false`) are skipped, unless every set is optional; then each
  of their options becomes a group.

## 5.17.0 - 2026-12-15

### Changed
- Update dependencies.

## 5.16.1 - 2026-12-08

### Fixed
- Fix `x509_hash` client ID check; compare base64url hash of `x5c[0]`.
- Fix empty `vp_formats_supported` check in `DIDAuthentication` conversion.

## 5.16.0 - 2026-10-16

### Added
- Export `createAuthorizationResponse()` for use w/o directly sending an
  authorization response.

## 5.15.3 - 2026-10-06

### Fixed
- Use integer COSE key labels in `jwkToCoseKey()`.
- Fix P-384 detection in `coseKeyToJwk()`.

## 5.15.2 - 2026-10-05

### Fixed
- Fix Annex C hpke `info`; use raw CBOR-encoded `SessionTranscript`; do not
  use `SessionTranscriptBytes`, i.e., exclude the CBOR tag 24 wrapper.
- Fix `coseKeyToJwk` internal helper.

## 5.15.1 - 2026-10-03

### Fixed
- Use object instead of array for `EncryptionParameters` for Annex C handover.
- Use Map instead of object for COSE_Key.

## 5.15.0 - 2026-09-23

### Added
- Return additional detected `envelope`, `presentation`, and `mdocOptions`
  when parsing an authorization response; `mdocOptions` will be `undefined`
  if an mdoc response was not detected, otherwise it will include an
  `expectedHandover` and an `expectedSessionTranscript` (the latter will be
  cbor-encoded and base64url-encoded).
- Pass `mdocOptions` to `getDecryptParameters()` during authorization response
  parsing. Note that within `getDecryptParameters()`, `mdocOptions` will
  be incomplete, including only those values that are available prior to
  decryption, e.g., `expectedSessionTranscript` and some components of
  `expectedHandover` will be `undefined`.

## 5.14.0 - 2026-08-28

### Added
- Add support for `application/mdoc` as the media type for mso mdoc enveloped
  credentials, including when reading/converting `acceptedEnvelopes` which
  will also include `meta: {docType}` when using this new media type. This is
  now preferred over `application/mdl`. Notably, `application/mdoc-vp-token`
  is now also accepted for mdoc device responses expressed as base64url-
  encoded `vp_token` values, but this media type is presently not output from
  the parser to avoid a breaking change.
- Expose `mdoc` export for mdoc-related functions. This exposes the same API
  as `mdl` does (but this pathway is now deprecated).

## 5.13.2 - 2026-07-19

### Fixed
- Fix `@context` matching in `credentialMatches()`. Now non-flat JSON pointer
  maps properly preserve `@context` inputs as ordered lists (using arrays)
  instead of expressing them as sets.

## 5.13.1 - 2026-06-09

### Fixed
- Ensure `validate()` is awaited when getting an authz request.
- Improve `client_id` backwards compatibility matching; allow an embedded
  request that provides an unprefixed `client_id` to be matched against a
  retrieved authz request's prefixed `client_id` if the authz request
  announces a `client_id_scheme` such that the unprefixed values would match.

## 5.13.0 - 2026-05-06

### Added
- Allow `getDidOptions()` to be passed to `requestCredentials()` instead of
  `did` and `didProofSigner`. The function `getDidOptions()` must return
  an object with `did` and `didProofSigner` keys (and values) -- or a Promise
  that resolves to such an object. The function will be passed the
  `issuerConfig` and the `credentialConfiguration` for the particular
  request that needs DID options so a DID proof can be generated. Passing
  `did` and `didProofSigner` directly is now considered deprecated.

## 5.12.1 - 2026-05-06

### Fixed
- Do not send `proof_type` in an OID4VCI 1.0 formatted request.

## 5.12.0 - 2026-05-06

### Added
- Add support for `di_vp` DID proof type during OID4VCI.

## 5.11.0 - 2026-05-01

### Added
- Support parsing `vp_token` values that are DCQL credential response
  wrappers.

## 5.10.0 - 2026-03-30

### Added
- If OID4VCI server supports `authorization_details`, include it in the
  access token request.

### Changed
- Build OID4VCI 1.0 compliant credential requests and improve general offer
  processing and matching against credential configurations.

## 5.9.1 - 2026-03-17

### Fixed
- Improve `client_id` VPR conversion when using `redirect_uri` as a prefix.
  The client ID should be used as the `domain` in a VPR and it should include
  its prefix if present. When converting `domain` value from a VPR that
  includes a prefix, it should be stripped to populate the default value for
  `response_uri` when that same prefix is used.

## 5.9.0 - 2026-03-14

### Added
- Add `getPostBody()` option to `oid4vp.authzRequest.get()` that can be passed
  in support of the optional `request_uri_method=post` OID4VP 1.0+ parameter.
  The function must return an object (or a Promise that resolves to such an
  object) with `body` set to the POST body that will be sent to the server when
  requesting the authorization request, provided that the server announces it
  uses the POST method for providing the authorization request. The `body`
  value is expected to be a `URLSearchParams` instance that expresses the
  desired parameters defined in OID4VP 1.0 section 5.10.
- Use `request_uri_method=post` if parsed from authz request URL.
- Map `expected_origins[0]` to `domain` when converting an authz request that
  uses a DC API response mode and includes no `response_uri`.

## 5.8.0 - 2026-03-11

### Added
- Add `oid4vp.mdl.encodeSessionTranscript()` API. This API can be called with
  `handover` options to return an mDL SessionTranscript variant for
  implementing ISO-18013-7 (various annexes).
- Include `recipientPublicJwk`, `recipientPublicJwkThumbprint`, and
  `vpTokenMediaType` (when detectable) in return value from
  `oid4vp.authzResponse.parseAuthorizationResponse()`.
- Allow `authorizationRequest` to be passed to
  `oid4vp.authzResponse.parseAuthorizationResponse()` to allow for more
  accurate `responseMode` detection and validation.
- Support creating ISO 18013-7 DC API (Annex C and D) responses.
- Support parsing ISO 18013-7 DC API (Annex C and D) responses.

## 5.7.2 - 2026-02-10

### Fixed
- Re-release of 5.7.1; no changes.

## 5.7.1 - 2026-02-10

### Fixed
- Handle VPR => PE conversion for property existence queries by ensuring
  empty strings only generate a type check and not a literal equality
  constraint.

## 5.7.0 - 2026-02-02

### Added
- Add support for string values in `acceptedCryptosuites` and
  object values in `acceptedEnvelopes` in VPR queries.

## 5.6.3 - 2026-01-31

### Fixed
- Handle VPR => PE conversion case with a VPR that has no `QueryByExample`
  or no `DIDAuthentication` queries.

## 5.6.2 - 2026-01-24

### Fixed
- No-op; re-release of 5.6.1.

## 5.6.1 - 2026-01-24

### Fixed
- Ensure `submission_requirements` is used in presentation exchange to
  differentiate between different groups of acceptable inputs. The
  "group" terminology used in VPR and the "group" terminology in PE
  is not identical; in VPR, a single `group` is always selected, but
  in PE the selection criteria is determined by `submission_requirements`
  rules that indicate how to pick `input_descriptors`. So, each VPR
  group is mapped to a PE `input_descriptor`, but each one is in the
  same PE "group". Finally the `submission_requirements` indicate that
  a single `input_descriptor` from the PE "group" must be selected.

## 5.6.0 - 2026-01-22

### Added
- Add support for credential and presentation format requirements
  in presentation definition format section (`presentation_definition.format`).

## 5.5.0 - 2026-01-21

### Added
- Add support for credential format requirements (`ldp_vc` and `jwt_vc_json`)
  in presentation definition input descriptors when converting from VPR.

### Fixed
- Fix DCQL `type_values` nesting level.

## 5.4.1 - 2026-01-20

### Fixed
- Add `vp_formats.jwt_vp` and `vp_formats.jwt_vp_json` to `client_metadata`
  when converting VPR => authz request (for backwards compatibility).

## 5.4.0 - 2026-01-17

### Changed
- Improve `DIDAuthentication` query conversion between OID4VP authorization
  requests w/DCQL and VPR. Now, if multiple `DIDAuthentication` queries
  are provided in a VPR, the merged accepted accepted cryptosuites and
  envelopes will appear in the authz request's `vp_formats_supported` field
  instead of only using the last `DIDAuthentication` query's values. When
  converting from an authz request to a VPR, multiple `DIDAuthentication`
  queries will be generated (one per group as needed), even if they are
  duplicates, so as to ensure each `group` has a `DIDAuthentication`
  query.

## 5.3.0 - 2025-12-01

### Added
- Add `encryptionOptions.enc` option for encrypting authz responses
  using `A128GCM`.

## 5.2.1 - 2025-11-20

### Fixed
- Fix bug related to typo w/`vp_formats_supported`.
- Generate `presentation_definition` for zero or greater than one
  `QueryByExample` when converting query formats.
- Do not generate empty `credentials`/`credential_sets` in DCQL queries.

## 5.2.0 - 2025-11-17

### Added
- Add support for converting `QueryByExample` to/from DCQL.
- Add `query` API with these utilities:
  - `query.credentialMatches({credential, map})`: Returns whether the given
    credential matches the given JSON pointer map. A JSON pointer map must be
    generated using one of the follow methods:
    - `query.dcql.toJsonPointerMap(...)`: Converts a DCQL `credential`
    query to a JSON pointer map.
    - `query.presentationExchange.toJsonPointerMap(...)`: Converts a
      presentation exchange input descriptor to a JSON pointer map.
    - `query.queryByExample.toJsonPointerMap(...)`: Converts a
      `QueryByExample` `example` object to a JSON pointer map.

## 5.1.0 - 2025-08-31

### Added
- Add `oid4vp.verifier.parseAuthorizationResponse()` helper that OID4VP
  verifiers can use to parse authorization responses.

## 5.0.0 - 2025-08-30

### Added
- When `getVerificationKey` is not passed when getting a signed authorization
  request, if the `x5c` claim is present, automatically use the public key
  from its leaf certificate to verify the JWT. This is the expected behavior
  for `x509_san_dns` and `x509_hash` anyway. If other schemes are supported
  by the caller, they must provide `getVerificationKey` and can return the
  passed `certificatePublicKey` for those schemes and another key for other
  schemes (such as DID-based schemes, which will require a DID resolver to
  be used). The unprotected `scheme` and unprotected `authorizationRequest`
  are passed to enable checking of the scheme or other parameters that might
  be needed to make a key decision consistent with what is to be verified.
- The parameter `getTrustedCertificates({x5c, chain, authorizationRequest})`
  must be provided when getting an authorization request if any of the
  `x509_*` client ID schemes are supported by the caller. This function must
  return an array of PEM or base64-encoded certificates, each of which will
  be considered trusted, i.e., if any of these certificates is found when
  verifying a certificate chain, the verification process will halt assuming
  trust has been established, even if the trusted certificate found is not a
  root certificate.

### Removed
- **BREAKING**: Remove support for `client_metadata_uri` and
  `presentation_definition_uri` in authorization responses. These have been
  removed from the latest OID4VP specification, are considered unnecessarily
  complex, and are predicted to be very rarely used.

## 4.4.0 - 2025-08-25

### Added
- Add OID4VP encrypted authz response implementation.
- Add OID4VP signed authz request verification. When getting an
  authorization request, a (optionally async)
  `getVerificationKey({protectedHeader})` function must be provided
  as an option in order to provide key material for verification. If
  not provided when a signed authz request is required based on the
  client ID scheme/prefix or client metadata, then a `NotFoundError`
  will be thrown during JWT verification.
- Add support for OID4VP `direct_post.jwt` response mode.
- Add `selectJwk()` utility.
- Expose authz request, authz response, and convert utilities via
  `oid4vp.authzRequest.*`, `oid4vp.authzResponse.*`, and
  `oid4vp.convert.*` respectively. Future releases may make these more
  easily importable as individual symbols w/tree-shaking support.

### Changed
- Update dependencies.

## 4.3.0 - 2024-11-10

### Added
- Add `getNonce` to client API for use with OID4VCI `nonce_endpoint`.
- Add option to pass `nonce` to `requestCredential(s)`.

## 4.2.0 - 2024-10-15

### Changed
- Update dependencies.

## 4.1.0 - 2024-10-01

### Added
- Auto-detect whether to include `vc` in the JSON paths when
  computing presentation definition constraints from a VPR.

### Fixed
- Ensure duplicate paths aren't used when generating a VPR from a presentation
  definition.

## 4.0.0 - 2024-09-20

### Changed
- **BREAKING**: Use `allOf` instead of an invalid `contains` with an
  array value when generating presentation filters from a VPR.

## 3.8.0 - 2024-09-20

### Added
- Accept `allOf` in combination with `contains` for array schemas.

## 3.7.0 - 2024-08-22

### Added
- Add support for fetching credential offer from `credential_offer_uri` via
  `getCredentialOffer()`.
- Improve automatic credential definition selection from a credential offer
  based on the specified `format`.

## 3.6.0 - 2024-08-22

### Added
- Add support for issuer configuration URLs that do not match RFC 8414,
  but instead match the OID4VCI spec, i.e., `<issuer>/.well-known/...` will
  be accepted and not just `<issuer origin>/.well-known/.../<issuer path>`.
- Add support for parsing and using credential offers with `credentials`
  or `credential_configuration_ids` that include credential configuration
  IDs that are present in the issuer configuration.

## 3.5.0 - 2024-08-08

### Added
- Allow `vpToken` param to be given when sending an authorization response.
  This param is optional and does not replace the `verifiablePresentation`
  parameter which is required to build the presentation submission. The
  `vpToken` param can be used if the format of the `vp_token` is not
  the plain JSON expression of the `verifiablePresentation`, but is instead
  some enveloping format that wraps the VP, such as a JWT (as in VC-JWT).

## 3.4.1 - 2024-07-29

### Fixed
- Ensure `presentation_required` error is properly nested.

## 3.4.0 - 2024-07-15

### Added
- Allow `format` to be passed when requesting credentials.

### Changed
- Allow any `format` to be used in credential requests.

## 3.3.0 - 2024-01-24

### Changed
- Update `@digitalbazaar/http-client` to 4.0.0.

## 3.2.0 - 2023-11-30

### Changed
- Add `prefixJwtVcPath` option to add an additional JSON path that includes
  the JWT W3C VC 1.1 'vc' prefix to presentation definition constraints fields.

## 3.1.0 - 2023-10-25

### Added
- Add basic OID4VP support. There are many differences in OID4VP
  implementations in the ecosystem today and OID4VP is still in
  draft form. This implementation supports a profile of draft 20
  that uses LDP / Data Integrity secured VCs and provides utility
  functions for converting a subset of VPRs to authorization
  requests and vice versa. This OID4VP implementation should be
  considered experimental as the ecosystem matures and changes
  are made.

## 3.0.1 - 2023-08-09

### Fixed
- Ensure authorization server metadata is retrieved along with credential
  issuer metadata. This information is combined to create the `issuerConfig`
  stored in the client. The client also stores `metadata` with the original
  metadata from each to allow differentiation as needed. A future version may
  remove `issuerConfig` to avoid any conflation that was the result of previous
  versions of the OID4VCI spec and implementations built off of this client.

## 3.0.0 - 2023-08-09

### Changed
- **BREAKING**: The client now uses `.well-known/openid-credential-issuer`
  instead of `.well-known/oauth-authorization-server` to match the
  current version of the OID4VCI spec as of this date.

## 2.0.0 - 2023-06-01

### Added
- Initial release, see individual commits for history. Notably,
  no version 1.x was released under this name, instead it was
  released as `@digitalbazaar/oidc4vci-client`.
