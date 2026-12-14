/*!
 * Copyright (c) 2025-2026 Digital Bazaar, Inc. All rights reserved.
 */
import {
  _fromQueryByExampleQuery, _toQueryByExampleQueries, _toQueryByExampleQuery,
  dcqlQueryToVprGroups
} from '../../lib/query/dcql.js';
import chai from 'chai';

chai.should();
const {expect} = chai;

describe('query.dcql', () => {
  describe('QueryByExample => DCQL', () => {
    it('should handle "acceptedEnvelopes"', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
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
              type: 'BirthCertificate'
            }
          },
          acceptedEnvelopes: ['application/jwt']
        }
      });
      expect(dcqlCredentialQuery.id).to.exist;
      expect(dcqlCredentialQuery.format).to.eql('jwt_vc_json');
      expect(dcqlCredentialQuery.meta.type_values).to.deep.equal([
        ['BirthCertificateCredential']
      ]);
      expect(dcqlCredentialQuery.claims).to.deep.equal([
        {
          path: ['@context', 0],
          values: ['https://www.w3.org/ns/credentials/v2']
        },
        {
          path: ['@context', 1],
          values: ['https://w3id.org/vital-records/v1rc4']
        },
        {
          path: ['type', null],
          values: ['BirthCertificateCredential']},
        {
          path: ['credentialSubject', 'type'],
          values: ['BirthCertificate']
        }
      ]);
    });
    it('should process deep query', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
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
      expect(dcqlCredentialQuery.id).to.exist;
      expect(dcqlCredentialQuery.format).to.eql('ldp_vc');
      expect(dcqlCredentialQuery.meta.type_values).to.deep.equal([
        ['BirthCertificateCredential']
      ]);
      expect(dcqlCredentialQuery.claims).to.deep.equal([
        {
          path: ['@context', 0],
          values: ['https://www.w3.org/ns/credentials/v2']
        },
        {
          path: ['@context', 1],
          values: ['https://w3id.org/vital-records/v1rc4']
        },
        {
          path: ['type', null],
          values: ['BirthCertificateCredential']},
        {
          path: ['credentialSubject', 'type'],
          values: ['BirthCertificate']
        },
        {
          path: ['credentialSubject', 'certifier' ]},
        {
          path: ['credentialSubject', 'newborn', 'name']},
        {
          path: ['credentialSubject', 'newborn', 'birthDate']},
        {
          path: ['credentialSubject', 'newborn', 'parent', 0, 'name'],
          values: ['John Doe']
        }
      ]);
    });
    it('should process deep query and nullyify indices', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
        nullyifyArrayIndices: true,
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
      expect(dcqlCredentialQuery.id).to.exist;
      expect(dcqlCredentialQuery.format).to.eql('ldp_vc');
      expect(dcqlCredentialQuery.meta.type_values).to.deep.equal([
        ['BirthCertificateCredential']
      ]);
      expect(dcqlCredentialQuery.claims).to.deep.equal([
        {
          path: ['@context', 0],
          values: ['https://www.w3.org/ns/credentials/v2']
        },
        {
          path: ['@context', 1],
          values: ['https://w3id.org/vital-records/v1rc4']
        },
        {
          path: ['type', null],
          values: ['BirthCertificateCredential']},
        {
          path: ['credentialSubject', 'type'],
          values: ['BirthCertificate']
        },
        {
          path: ['credentialSubject', 'certifier' ]},
        {
          path: ['credentialSubject', 'newborn', 'name']},
        {
          path: ['credentialSubject', 'newborn', 'birthDate']},
        {
          path: ['credentialSubject', 'newborn', 'parent', null, 'name'],
          values: ['John Doe']
        }
      ]);
    });
  });
  it('should process array of arrays query', async () => {
    const dcqlCredentialQuery = _fromQueryByExampleQuery({
      credentialQuery: {
        reason: 'Present your geolocation credential to claim the prize.',
        example: {
          '@context': [
            'https://www.w3.org/ns/credentials/v2',
            'https://www.w3.org/ns/credentials/examples/v2'
          ],
          type: [
            'ExampleGeoLocationCredential'
          ],
          credentialSubject: {
            type: 'ExampleGeoLocation',
            location: [[0, 1], [2, 3]]
          }
        }
      }
    });
    expect(dcqlCredentialQuery.id).to.exist;
    expect(dcqlCredentialQuery.format).to.eql('ldp_vc');
    expect(dcqlCredentialQuery.meta.type_values).to.deep.equal([
      ['ExampleGeoLocationCredential']
    ]);
    expect(dcqlCredentialQuery.claims).to.deep.equal([
      {
        path: ['@context', 0],
        values: ['https://www.w3.org/ns/credentials/v2']
      },
      {
        path: ['@context', 1],
        values: ['https://www.w3.org/ns/credentials/examples/v2']
      },
      {
        path: ['type', null],
        values: ['ExampleGeoLocationCredential']},
      {
        path: ['credentialSubject', 'type'],
        values: ['ExampleGeoLocation']
      },
      {
        path: ['credentialSubject', 'location', 0, 0],
        values: [0]
      },
      {
        path: ['credentialSubject', 'location', 0, 1],
        values: [1]
      },
      {
        path: ['credentialSubject', 'location', 1, 0],
        values: [2]
      },
      {
        path: ['credentialSubject', 'location', 1, 1],
        values: [3]
      }
    ]);
  });
  it('should process array of arrays of arrays query', async () => {
    const dcqlCredentialQuery = _fromQueryByExampleQuery({
      credentialQuery: {
        reason: 'Present your tensor credential to claim the prize.',
        example: {
          '@context': [
            'https://www.w3.org/ns/credentials/v2',
            'https://www.w3.org/ns/credentials/examples/v2'
          ],
          type: [
            'ExampleTensorCredential'
          ],
          credentialSubject: {
            type: 'ExampleTensor',
            tensor: [[[0, 1], [2, 3]], [[4, 5], [6, 7]]]
          }
        }
      }
    });
    expect(dcqlCredentialQuery.id).to.exist;
    expect(dcqlCredentialQuery.format).to.eql('ldp_vc');
    expect(dcqlCredentialQuery.meta.type_values).to.deep.equal([
      ['ExampleTensorCredential']
    ]);
    expect(dcqlCredentialQuery.claims).to.deep.equal([
      {
        path: ['@context', 0],
        values: ['https://www.w3.org/ns/credentials/v2']
      },
      {
        path: ['@context', 1],
        values: ['https://www.w3.org/ns/credentials/examples/v2']
      },
      {
        path: ['type', null],
        values: ['ExampleTensorCredential']},
      {
        path: ['credentialSubject', 'type'],
        values: ['ExampleTensor']
      },
      {
        path: ['credentialSubject', 'tensor', 0, 0, 0],
        values: [0]
      },
      {
        path: ['credentialSubject', 'tensor', 0, 0, 1],
        values: [1]
      },
      {
        path: ['credentialSubject', 'tensor', 0, 1, 0],
        values: [2]
      },
      {
        path: ['credentialSubject', 'tensor', 0, 1, 1],
        values: [3]
      },
      {
        path: ['credentialSubject', 'tensor', 1, 0, 0],
        values: [4]
      },
      {
        path: ['credentialSubject', 'tensor', 1, 0, 1],
        values: [5]
      },
      {
        path: ['credentialSubject', 'tensor', 1, 1, 0],
        values: [6]
      },
      {
        path: ['credentialSubject', 'tensor', 1, 1, 1],
        values: [7]
      }
    ]);
  });
  it('should process array of arrays inside objects query', async () => {
    const dcqlCredentialQuery = _fromQueryByExampleQuery({
      credentialQuery: {
        reason: 'Present your dimensions credential to claim the prize.',
        example: {
          '@context': [
            'https://www.w3.org/ns/credentials/v2',
            'https://www.w3.org/ns/credentials/examples/v2'
          ],
          type: [
            'ExampleDimensionsCredential'
          ],
          credentialSubject: {
            type: 'ExampleDimensions',
            outer: [
              [{
                inner: [[0, 1], [2, 3]]
              }],
              [{
                inner: [[4, 5], [6, 7]]
              }]
            ]
          }
        }
      }
    });
    expect(dcqlCredentialQuery.id).to.exist;
    expect(dcqlCredentialQuery.format).to.eql('ldp_vc');
    expect(dcqlCredentialQuery.meta.type_values).to.deep.equal([
      ['ExampleDimensionsCredential']
    ]);
    expect(dcqlCredentialQuery.claims).to.deep.equal([
      {
        path: ['@context', 0],
        values: ['https://www.w3.org/ns/credentials/v2']
      },
      {
        path: ['@context', 1],
        values: ['https://www.w3.org/ns/credentials/examples/v2']
      },
      {
        path: ['type', null],
        values: ['ExampleDimensionsCredential']},
      {
        path: ['credentialSubject', 'type'],
        values: ['ExampleDimensions']
      },
      {
        path: ['credentialSubject', 'outer', 0, 0, 'inner', 0, 0],
        values: [0]
      },
      {
        path: ['credentialSubject', 'outer', 0, 0, 'inner', 0, 1],
        values: [1]
      },
      {
        path: ['credentialSubject', 'outer', 0, 0, 'inner', 1, 0],
        values: [2]
      },
      {
        path: ['credentialSubject', 'outer', 0, 0, 'inner', 1, 1],
        values: [3]
      },
      {
        path: ['credentialSubject', 'outer', 1, 0, 'inner', 0, 0],
        values: [4]
      },
      {
        path: ['credentialSubject', 'outer', 1, 0, 'inner', 0, 1],
        values: [5]
      },
      {
        path: ['credentialSubject', 'outer', 1, 0, 'inner', 1, 0],
        values: [6]
      },
      {
        path: ['credentialSubject', 'outer', 1, 0, 'inner', 1, 1],
        values: [7]
      }
    ]);
  });

  describe('DCQL => QueryByExample', () => {
    it('should handle "acceptedEnvelopes"', async () => {
      const credentialQuery = _toQueryByExampleQuery({
        dcqlCredentialQuery: {
          id: crypto.randomUUID(),
          format: 'jwt_vc_json',
          meta: {
            reason:
            `Please present your child's birth certificate to complete ` +
              'the verification process.',
            type_values: [
              ['https://www.w3.org/2018/credentials#VerifiableCredential']
            ]
          },
          claims: [
            {
              path: ['@context', 0],
              values: ['https://www.w3.org/ns/credentials/v2']
            },
            {
              path: ['@context', 1],
              values: ['https://w3id.org/vital-records/v1rc4']
            },
            {
              path: ['type', null],
              values: ['BirthCertificateCredential']},
            {
              path: ['credentialSubject', 'type'],
              values: ['BirthCertificate']
            },
            {
              path: ['credentialSubject', 'certifier' ]},
            {
              path: ['credentialSubject', 'newborn', 'name']},
            {
              path: ['credentialSubject', 'newborn', 'birthDate']},
            {
              path: ['credentialSubject', 'newborn', 'parent', 0, 'name'],
              values: ['John Doe']
            }
          ]
        }
      });

      const expectedCredentialQuery = {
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
            certifier: '',
            newborn: {
              name: '',
              birthDate: '',
              parent: [{
                name: 'John Doe'
              }]
            }
          }
        },
        acceptedEnvelopes: ['application/jwt']
      };

      expect(credentialQuery).to.deep.equal(expectedCredentialQuery);
    });
    it('should process deep query', async () => {
      const credentialQuery = _toQueryByExampleQuery({
        dcqlCredentialQuery: {
          id: crypto.randomUUID(),
          format: 'ldp_vc',
          meta: {
            reason:
            `Please present your child's birth certificate to complete ` +
              'the verification process.',
            type_values: [
              ['https://www.w3.org/2018/credentials#VerifiableCredential']
            ]
          },
          claims: [
            {
              path: ['@context', 0],
              values: ['https://www.w3.org/ns/credentials/v2']
            },
            {
              path: ['@context', 1],
              values: ['https://w3id.org/vital-records/v1rc4']
            },
            {
              path: ['type', null],
              values: ['BirthCertificateCredential']},
            {
              path: ['credentialSubject', 'type'],
              values: ['BirthCertificate']
            },
            {
              path: ['credentialSubject', 'certifier' ]},
            {
              path: ['credentialSubject', 'newborn', 'name']},
            {
              path: ['credentialSubject', 'newborn', 'birthDate']},
            {
              path: ['credentialSubject', 'newborn', 'parent', 0, 'name'],
              values: ['John Doe']
            }
          ]
        }
      });

      const expectedCredentialQuery = {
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
            certifier: '',
            newborn: {
              name: '',
              birthDate: '',
              parent: [{
                name: 'John Doe'
              }]
            }
          }
        }
      };

      expect(credentialQuery).to.deep.equal(expectedCredentialQuery);
    });
  });

  describe('DCQL "credential_sets" => VPR groups', () => {
    const credentials = ['id', 'degree', 'license', 'passport'].map(id => ({
      id,
      format: 'ldp_vc',
      claims: [{path: ['credentialSubject', id]}]
    }));

    // returns the credential query IDs in each group, using the claim name
    // that each test credential query requires
    function groupIds({groupMap}) {
      return [...groupMap.values()].map(group => group.get('QueryByExample')
        .map(q => Object.keys(q.credentialQuery.example.credentialSubject)[0]));
    }

    it('should use a single group without "credential_sets"', async () => {
      const groupMap = dcqlQueryToVprGroups({dcql_query: {credentials}});
      groupIds({groupMap}).should.deep.equal([
        ['id', 'degree', 'license', 'passport']
      ]);
    });

    it('should use a group per option for one set', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials,
          credential_sets: [{options: [['degree'], ['license']]}]
        }
      });
      groupIds({groupMap}).should.deep.equal([['degree'], ['license']]);
    });

    it('should require every set', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials,
          credential_sets: [
            {options: [['id']]},
            {options: [['degree'], ['license']]}
          ]
        }
      });
      groupIds({groupMap}).should.deep.equal([
        ['id', 'degree'],
        ['id', 'license']
      ]);
    });

    it('should combine options from every set', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials,
          credential_sets: [
            {options: [['id'], ['passport']]},
            {options: [['degree'], ['license']]}
          ]
        }
      });
      groupIds({groupMap}).should.deep.equal([
        ['id', 'degree'],
        ['id', 'license'],
        ['passport', 'degree'],
        ['passport', 'license']
      ]);
    });

    it('should skip optional sets', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials,
          credential_sets: [
            {options: [['id']]},
            {options: [['degree'], ['license']], required: false}
          ]
        }
      });
      groupIds({groupMap}).should.deep.equal([['id']]);
    });

    it('should list a credential query once per group', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials,
          credential_sets: [
            {options: [['id', 'degree']]},
            {options: [['degree'], ['license']]}
          ]
        }
      });
      groupIds({groupMap}).should.deep.equal([
        ['id', 'degree'],
        ['id', 'degree', 'license']
      ]);
    });
  });

  describe('"type_values"', () => {
    const VC_TYPE =
      'https://www.w3.org/2018/credentials#VerifiableCredential';

    it('should write every example type to "type_values"', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
        credentialQuery: {
          example: {type: ['VerifiableCredential', 'ExampleCredential']}
        }
      });
      dcqlCredentialQuery.meta.type_values.should.deep.equal([
        ['VerifiableCredential', 'ExampleCredential']
      ]);
    });

    it('should write a string example type to "type_values"', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
        credentialQuery: {example: {type: 'ExampleCredential'}}
      });
      dcqlCredentialQuery.meta.type_values.should.deep.equal([
        ['ExampleCredential']
      ]);
    });

    it('should write default "type_values" without a type', async () => {
      for(const example of [{}, {type: ''}, {type: []}]) {
        const dcqlCredentialQuery = _fromQueryByExampleQuery({
          credentialQuery: {example}
        });
        dcqlCredentialQuery.meta.type_values.should.deep.equal([[VC_TYPE]]);
      }
    });

    it('should write "type_values" for "jwt_vc_json"', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
        credentialQuery: {
          example: {type: ['ExampleCredential']},
          acceptedEnvelopes: ['application/jwt']
        }
      });
      dcqlCredentialQuery.format.should.equal('jwt_vc_json');
      dcqlCredentialQuery.meta.type_values.should.deep.equal([
        ['ExampleCredential']
      ]);
    });

    it('should read "type_values" as the example type', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          meta: {type_values: [['VerifiableCredential', 'ExampleCredential']]},
          claims: [{path: ['credentialSubject', 'name']}]
        }
      });
      queries.map(q => q.example).should.deep.equal([{
        credentialSubject: {name: ''},
        type: ['VerifiableCredential', 'ExampleCredential']
      }]);
    });

    it('should use "type_values" in place of a "type" claim', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          meta: {type_values: [['ExampleCredential']]},
          claims: [{path: ['type', null], values: ['OtherCredential']}]
        }
      });
      queries.map(q => q.example).should.deep.equal([
        {type: ['ExampleCredential']}
      ]);
    });

    it('should treat default "type_values" as no type constraint',
      async () => {
        const queries = _toQueryByExampleQueries({
          dcqlCredentialQuery: {
            id: 'x',
            format: 'ldp_vc',
            meta: {type_values: [[VC_TYPE]]},
            claims: [{path: ['type', null], values: ['ExampleCredential']}]
          }
        });
        queries.map(q => q.example).should.deep.equal([
          {type: ['ExampleCredential']}
        ]);
      });

    it('should read each "type_values" alternative as a query', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          meta: {
            type_values: [
              ['ExampleCredential'],
              ['VerifiableCredential', 'OtherCredential']
            ]
          },
          claims: [{path: ['credentialSubject', 'name']}]
        }
      });
      queries.map(q => q.example).should.deep.equal([{
        credentialSubject: {name: ''},
        type: ['ExampleCredential']
      }, {
        credentialSubject: {name: ''},
        type: ['VerifiableCredential', 'OtherCredential']
      }]);
    });

    it('should make a group per "type_values" alternative', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials: [{
            id: 'id',
            format: 'ldp_vc',
            meta: {type_values: [['IdCredential']]}
          }, {
            id: 'degree',
            format: 'ldp_vc',
            meta: {type_values: [['BachelorDegree'], ['MasterDegree']]}
          }]
        }
      });
      const groups = [...groupMap.values()].map(group => group
        .get('QueryByExample').map(q => q.credentialQuery.example.type));
      groups.should.deep.equal([
        [['IdCredential'], ['BachelorDegree']],
        [['IdCredential'], ['MasterDegree']]
      ]);
    });

    it('should keep every type after a round trip', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
        credentialQuery: {
          example: {
            type: ['VerifiableCredential', 'ExampleCredential'],
            credentialSubject: {name: ''}
          }
        }
      });
      const queries = _toQueryByExampleQueries({dcqlCredentialQuery});
      queries.map(q => q.example).should.deep.equal([{
        type: ['VerifiableCredential', 'ExampleCredential'],
        credentialSubject: {name: ''}
      }]);
    });
  });
});
