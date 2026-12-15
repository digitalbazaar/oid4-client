/*!
 * Copyright (c) 2022-2025 Digital Bazaar, Inc. All rights reserved.
 */
import {
  _fromQueryByExampleQuery, presentationDefinitionToVprGroups,
  vprGroupsToPresentationDefinition
} from '../../lib/query/presentationExchange.js';
import chai from 'chai';

chai.should();
const {expect} = chai;

describe('query.presentationExchange', () => {
  describe('QueryByExample => Presentation Definition', () => {
    it('should NOT include "vc" prefix in paths', async () => {
      const presentation_definition = _fromQueryByExampleQuery({
        credentialQuery: {
          reason: 'Please present your Driver\'s License to complete the ' +
            'verification process.',
          example: {
            '@context': [
              'https://www.w3.org/2018/credentials/v1',
              'https://w3id.org/vdl/v1',
              'https://w3id.org/vdl/aamva/v1'
            ],
            type: [
              'Iso18013DriversLicenseCredential'
            ]
          }
        },
        prefixJwtVcPath: false
      });
      expect(presentation_definition.submission_requirements).to.not.exist;
      expect(presentation_definition.constraints.fields[0].path).to.eql(
        ['$[\'@context\']']);
      expect(presentation_definition.constraints.fields[1].path).to.eql(
        ['$[\'type\']']);
    });

    it('should include "vc" prefix in paths', async () => {
      const presentation_definition = _fromQueryByExampleQuery({
        credentialQuery: {
          reason: 'Please present your Driver\'s License to complete the ' +
            'verification process.',
          example: {
            '@context': [
              'https://www.w3.org/2018/credentials/v1',
              'https://w3id.org/vdl/v1',
              'https://w3id.org/vdl/aamva/v1'
            ],
            type: [
              'Iso18013DriversLicenseCredential'
            ]
          }
        },
        prefixJwtVcPath: true
      });
      expect(presentation_definition.submission_requirements).to.not.exist;
      expect(presentation_definition.constraints.fields[0].path).to.eql([
        '$[\'@context\']',
        '$[\'vc\'][\'@context\']'
      ]);
      expect(presentation_definition.constraints.fields[1].path).to.eql([
        '$[\'type\']',
        '$[\'vc\'][\'type\']'
      ]);
    });

    it('auto-detect to NOT include "vc" w/unspecified security', async () => {
      const presentation_definition = _fromQueryByExampleQuery({
        credentialQuery: {
          reason: 'Please present your Driver\'s License to complete the ' +
            'verification process.',
          example: {
            '@context': [
              'https://www.w3.org/2018/credentials/v1',
              'https://w3id.org/vdl/v1',
              'https://w3id.org/vdl/aamva/v1'
            ],
            type: [
              'Iso18013DriversLicenseCredential'
            ]
          }
        }
      });
      expect(presentation_definition.submission_requirements).to.not.exist;
      expect(presentation_definition.constraints.fields[0].path).to.eql(
        ['$[\'@context\']']);
      expect(presentation_definition.constraints.fields[1].path).to.eql(
        ['$[\'type\']']);
    });

    it('auto-detect to NOT include "vc" w/acceptedCryptosuites', async () => {
      const presentation_definition = _fromQueryByExampleQuery({
        credentialQuery: {
          reason: 'Please present your Driver\'s License to complete the ' +
            'verification process.',
          example: {
            '@context': [
              'https://www.w3.org/2018/credentials/v1',
              'https://w3id.org/vdl/v1',
              'https://w3id.org/vdl/aamva/v1'
            ],
            type: [
              'Iso18013DriversLicenseCredential'
            ]
          },
          acceptedCryptosuites: ['bbs-2023']
        }
      });
      expect(presentation_definition.submission_requirements).to.not.exist;
      expect(presentation_definition.constraints.fields[0].path).to.eql(
        ['$[\'@context\']']);
      expect(presentation_definition.constraints.fields[1].path).to.eql(
        ['$[\'type\']']);
    });

    it('auto-detect to include "vc" w/acceptedEnvelopes', async () => {
      const presentation_definition = _fromQueryByExampleQuery({
        credentialQuery: {
          reason: 'Please present your Driver\'s License to complete the ' +
            'verification process.',
          example: {
            '@context': [
              'https://www.w3.org/2018/credentials/v1',
              'https://w3id.org/vdl/v1',
              'https://w3id.org/vdl/aamva/v1'
            ],
            type: [
              'Iso18013DriversLicenseCredential'
            ]
          },
          acceptedEnvelopes: ['application/jwt']
        }
      });
      expect(presentation_definition.submission_requirements).to.not.exist;
      expect(presentation_definition.constraints.fields[0].path).to.eql([
        '$[\'@context\']',
        '$[\'vc\'][\'@context\']'
      ]);
      expect(presentation_definition.constraints.fields[1].path).to.eql([
        '$[\'type\']',
        '$[\'vc\'][\'type\']'
      ]);
    });

    it('auto-detect to include "vc" w/both "accepted" methods', async () => {
      const presentation_definition = _fromQueryByExampleQuery({
        credentialQuery: {
          reason: 'Please present your Driver\'s License to complete the ' +
            'verification process.',
          example: {
            '@context': [
              'https://www.w3.org/2018/credentials/v1',
              'https://w3id.org/vdl/v1',
              'https://w3id.org/vdl/aamva/v1'
            ],
            type: [
              'Iso18013DriversLicenseCredential'
            ]
          },
          acceptedCryptosuites: ['bbs-2023'],
          acceptedEnvelopes: ['application/jwt']
        }
      });
      expect(presentation_definition.submission_requirements).to.not.exist;
      expect(presentation_definition.constraints.fields[0].path).to.eql([
        '$[\'@context\']',
        '$[\'vc\'][\'@context\']'
      ]);
      expect(presentation_definition.constraints.fields[1].path).to.eql([
        '$[\'type\']',
        '$[\'vc\'][\'type\']'
      ]);
    });

    it('should process deep query', async () => {
      const presentation_definition = _fromQueryByExampleQuery({
        credentialQuery: {
          reason: `Please present your child's birth certificate to complete ` +
            'the verification process.',
          example: {
            '@context': [
              'https://www.w3.org/ns/credentials/v2',
              'https://w3id.org/vital-records/v1rc4'
            ],
            type: [
              'BirthCertificateCredential'
            ],
            credentialSubject: {
              type: 'BirthCertificate',
              certifier: {},
              newborn: {
                name: '',
                birthDate: '',
                parent: [{
                  name: 'John Doe'
                }]
              }
            }
          }
        }
      });
      expect(presentation_definition.submission_requirements).to.not.exist;
      expect(presentation_definition.constraints.fields[0].path).to.eql(
        ['$[\'@context\']']);
      expect(presentation_definition.constraints.fields[1].path).to.eql(
        ['$[\'type\']']);
      expect(presentation_definition.constraints.fields).to.deep.equal([
        {
          path: [
            '$[\'@context\']'
          ],
          filter: {
            type: 'array',
            allOf: [
              {
                contains: {
                  type: 'string',
                  const: 'https://www.w3.org/ns/credentials/v2'
                }
              },
              {
                contains: {
                  type: 'string',
                  const: 'https://w3id.org/vital-records/v1rc4'
                }
              }
            ]
          }
        }, {
          path: [
            '$[\'type\']'
          ],
          filter: {
            type: 'array',
            allOf: [
              {
                contains: {
                  type: 'string',
                  const: 'BirthCertificateCredential'
                }
              }
            ]
          }
        }, {
          path: [
            '$[\'credentialSubject\'][\'type\']'
          ],
          filter: {
            type: 'string',
            const: 'BirthCertificate'
          }
        }, {
          path: [
            '$[\'credentialSubject\'][\'certifier\']'
          ],
          filter: {
            type: 'object'
          }
        }, {
          path: [
            '$[\'credentialSubject\'][\'newborn\'][\'name\']'
          ],
          filter: {
            type: 'string'
          }
        }, {
          path: [
            '$[\'credentialSubject\'][\'newborn\'][\'birthDate\']'
          ],
          filter: {
            type: 'string'
          }
        }, {
          path: [
            '$[\'credentialSubject\'][\'newborn\'][\'parent\']'
          ],
          filter: {
            type: 'array',
            allOf: [
              {
                contains: {
                  type: 'object'
                }
              }
            ]
          }
        }
      ]);
    });
  });

  describe('"submission_requirements" => VPR groups', () => {
    // each input descriptor requires the type that is its ID
    const descriptor = (id, group) => ({
      id,
      group,
      constraints: {
        fields: [{
          path: ['$.type'],
          filter: {type: 'array', contains: {type: 'string', const: id}}
        }]
      }
    });

    // returns the required type of each query in each group
    function groupTypes({groupMap}) {
      return [...groupMap.values()].map(group => group.get('QueryByExample')
        .map(q => q.credentialQuery.example.type));
    }

    it('should use a single group without requirements', async () => {
      const groupMap = presentationDefinitionToVprGroups({
        presentation_definition: {
          id: 'x',
          input_descriptors: [descriptor('A'), descriptor('B')]
        }
      });
      [...groupMap.keys()].should.deep.equal([undefined]);
      groupTypes({groupMap}).should.deep.equal([['A', 'B']]);
    });

    it('should make a group per input descriptor for "pick" 1', async () => {
      const groupMap = presentationDefinitionToVprGroups({
        presentation_definition: {
          id: 'x',
          submission_requirements: [{rule: 'pick', count: 1, from: 'G'}],
          input_descriptors: [descriptor('A', ['G']), descriptor('B', ['G'])]
        }
      });
      groupTypes({groupMap}).should.deep.equal([['A'], ['B']]);
      for(const [groupId, group] of groupMap) {
        group.get('QueryByExample')[0].group.should.equal(groupId);
      }
    });

    it('should require every input descriptor for "all"', async () => {
      const groupMap = presentationDefinitionToVprGroups({
        presentation_definition: {
          id: 'x',
          submission_requirements: [{rule: 'all', from: 'G'}],
          input_descriptors: [
            descriptor('A', ['G']),
            descriptor('B', ['G']),
            descriptor('C', ['H'])
          ]
        }
      });
      [...groupMap.keys()].should.deep.equal([undefined]);
      groupTypes({groupMap}).should.deep.equal([['A', 'B']]);
    });

    it('should combine every requirement', async () => {
      const groupMap = presentationDefinitionToVprGroups({
        presentation_definition: {
          id: 'x',
          submission_requirements: [
            {rule: 'all', from: 'G'},
            {rule: 'pick', count: 1, from: 'H'}
          ],
          input_descriptors: [
            descriptor('A', ['G']),
            descriptor('B', ['H']),
            descriptor('C', ['H'])
          ]
        }
      });
      groupTypes({groupMap}).should.deep.equal([['A', 'B'], ['A', 'C']]);
    });

    it('should ignore unsupported requirements', async () => {
      const groupMap = presentationDefinitionToVprGroups({
        presentation_definition: {
          id: 'x',
          submission_requirements: [{rule: 'pick', min: 1, from: 'G'}],
          input_descriptors: [descriptor('A', ['G']), descriptor('B', ['G'])]
        }
      });
      groupTypes({groupMap}).should.deep.equal([['A', 'B']]);
    });

    it('should throw on unsupported requirements when strict', async () => {
      let err;
      try {
        presentationDefinitionToVprGroups({
          strict: true,
          presentation_definition: {
            id: 'x',
            submission_requirements: [{rule: 'pick', count: 2, from: 'G'}],
            input_descriptors: [
              descriptor('A', ['G']), descriptor('B', ['G'])
            ]
          }
        });
      } catch(e) {
        err = e;
      }
      expect(err).to.exist;
      err.name.should.equal('NotSupportedError');
    });

    it('should keep VPR groups after a round trip', async () => {
      const groupMap = new Map(['A', 'B'].map(type => [type, new Map([[
        'QueryByExample', [{
          type: 'QueryByExample',
          group: type,
          credentialQuery: {example: {type}}
        }]
      ]])]));
      const presentation_definition = vprGroupsToPresentationDefinition({
        groupMap
      });
      groupTypes({
        groupMap: presentationDefinitionToVprGroups({presentation_definition})
      }).should.deep.equal([['A'], ['B']]);
    });
  });
});
