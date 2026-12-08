/*!
 * Copyright (c) 2026 Digital Bazaar, Inc. All rights reserved.
 */
import * as base64url from 'base64url-universal';
import {oid4vp, signJWT} from '../../lib/index.js';
import chai from 'chai';
import {generateCertificateChain} from '../certUtils.js';

chai.should();
const {expect} = chai;

describe('OID4VP "x509_hash" client ID scheme', () => {
  it('should accept a request with a matching hash', async () => {
    const {x5c, trustedCertificates, signer} = await _createVerifier();
    const clientId = `x509_hash:${await _hashLeaf({x5c})}`;

    const {authorizationRequest} = await _getAuthorizationRequest({
      clientId, x5c, trustedCertificates, signer
    });
    authorizationRequest.client_id.should.equal(clientId);
  });

  it('should accept a hash with base64url-only characters', async () => {
    // a base64url hash containing `-` or `_` differs from its base64 form;
    // generate chains until one is found so this case is always covered
    let verifier;
    let hash;
    for(let i = 0; i < 50; ++i) {
      verifier = await _createVerifier();
      hash = await _hashLeaf({x5c: verifier.x5c});
      if(/[-_]/.test(hash)) {
        break;
      }
    }
    hash.should.match(/[-_]/);

    const clientId = `x509_hash:${hash}`;
    const {authorizationRequest} = await _getAuthorizationRequest({
      clientId, ...verifier
    });
    authorizationRequest.client_id.should.equal(clientId);
  });

  it('should reject a request with a non-matching hash', async () => {
    const {x5c, trustedCertificates, signer} = await _createVerifier();
    // hash of a different leaf certificate
    const other = await _createVerifier();
    const clientId = `x509_hash:${await _hashLeaf({x5c: other.x5c})}`;

    let err;
    try {
      await _getAuthorizationRequest({
        clientId, x5c, trustedCertificates, signer
      });
    } catch(e) {
      err = e;
    }
    expect(err).to.exist;
    expect(err.cause?.name).to.equal('DataError');
    expect(err.cause?.message).to.include('"x509_hash"');
  });
});

async function _createVerifier() {
  const entities = await generateCertificateChain({
    leafConfig: {dnsName: 'mdl.reader.example'}
  });
  const x5c = [entities.leaf.b64Certificate];
  const trustedCertificates = [
    entities.intermediate.pemCertificate,
    entities.root.pemCertificate
  ];
  const signer = {
    async sign({data}) {
      const {keyPair} = entities.leaf.subject;
      const algorithm = {name: 'ECDSA', hash: {name: 'SHA-256'}};
      return new Uint8Array(await crypto.subtle.sign(
        algorithm, keyPair.privateKey, data));
    }
  };
  return {x5c, trustedCertificates, signer};
}

// base64url (no padding) SHA-256 of the leaf certificate DER
async function _hashLeaf({x5c}) {
  const der = Uint8Array.from(atob(x5c[0]), c => c.charCodeAt(0));
  const digest = await crypto.subtle.digest('SHA-256', der);
  return base64url.encode(new Uint8Array(digest));
}

async function _getAuthorizationRequest({
  clientId, x5c, trustedCertificates, signer
}) {
  const authorizationRequest = {
    aud: 'https://self-issued.me/v2',
    client_id: clientId,
    client_metadata: {
      require_signed_request_object: true
    },
    dcql_query: {
      credentials: [{
        id: 'mdl-id',
        format: 'mso_mdoc',
        meta: {doctype_value: 'org.iso.18013.5.1.mDL'},
        claims: [{path: ['org.iso.18013.5.1', 'age_over_21']}]
      }]
    },
    response_mode: 'direct_post',
    response_type: 'vp_token',
    response_uri: 'https://mdl.reader.example/authorization/response',
    nonce: crypto.randomUUID()
  };
  const protectedHeader = {
    typ: 'oauth-authz-req+jwt',
    alg: 'ES256',
    x5c
  };
  const jwt = await signJWT({
    payload: authorizationRequest, protectedHeader, signer
  });
  const searchParams = new URLSearchParams({
    client_id: clientId,
    request: jwt
  });
  return oid4vp.getAuthorizationRequest({
    url: `openid4vp://?${searchParams}`,
    getTrustedCertificates: () => trustedCertificates
  });
}
