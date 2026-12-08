/*!
 * Copyright (c) 2026 Digital Bazaar, Inc. All rights reserved.
 */
import chai from 'chai';
import {fromVpr} from '../../lib/convert/index.js';

chai.should();
const {expect} = chai;

describe('convert DIDAuthentication w/o formats', () => {
  const verifiablePresentationRequest = {
    query: [{
      type: 'DIDAuthentication',
      acceptedMethods: [{method: 'key'}]
    }],
    domain: 'redirect_uri:https://domain.example',
    challenge: '1234-challenge'
  };

  it('should omit "client_metadata" when not strict', async () => {
    const authorizationRequest = fromVpr({verifiablePresentationRequest});
    expect(authorizationRequest).to.exist;
    expect(authorizationRequest.client_metadata).to.not.exist;
  });

  it('should throw when strict', async () => {
    let err;
    try {
      fromVpr({verifiablePresentationRequest, strict: true});
    } catch(e) {
      err = e;
    }
    expect(err).to.exist;
    err.name.should.equal('OperationError');
    err.cause.name.should.equal('NotSupportedError');
    err.cause.message.should.include('"query.acceptedCryptosuites"');
  });
});
