/*!
 * Copyright (c) 2025-2026 Digital Bazaar, Inc. All rights reserved.
 */
import {
  _fromQueryByExampleQuery, _toQueryByExampleQueries, _toQueryByExampleQuery,
  dcqlCredentialQueryToJsonPointerMap, dcqlQueryToVprGroups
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
        ['https://www.w3.org/2018/credentials#VerifiableCredential']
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
        ['https://www.w3.org/2018/credentials#VerifiableCredential']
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
        ['https://www.w3.org/2018/credentials#VerifiableCredential']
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
      ['https://www.w3.org/2018/credentials#VerifiableCredential']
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
      ['https://www.w3.org/2018/credentials#VerifiableCredential']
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
      ['https://www.w3.org/2018/credentials#VerifiableCredential']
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

    it('should use a group per option when every set is optional', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials,
          credential_sets: [
            {options: [['id']], required: false},
            {options: [['degree'], ['license']], required: false}
          ]
        }
      });
      groupIds({groupMap}).should.deep.equal([['id'], ['degree'], ['license']]);
    });

    it('should throw on an unknown credential query ID', async () => {
      for(const option of [['unknown'], ['id', 'unknown']]) {
        let err;
        try {
          dcqlQueryToVprGroups({
            dcql_query: {credentials, credential_sets: [{options: [option]}]}
          });
        } catch(e) {
          err = e;
        }
        expect(err).to.exist;
        err.name.should.equal('DataError');
        err.message.should.include('"unknown"');
      }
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

  describe('DCQL "type" claims', () => {
    const VC_TYPE =
      'https://www.w3.org/2018/credentials#VerifiableCredential';

    it('should write one claim per example type', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
        credentialQuery: {
          example: {type: ['VerifiableCredential', 'ExampleCredential']}
        }
      });
      dcqlCredentialQuery.claims.should.deep.equal([
        {path: ['type', null], values: ['VerifiableCredential']},
        {path: ['type', null], values: ['ExampleCredential']}
      ]);
    });

    it('should keep the default "type_values"', async () => {
      const dcqlCredentialQuery = _fromQueryByExampleQuery({
        credentialQuery: {
          example: {type: ['VerifiableCredential', 'ExampleCredential']}
        }
      });
      dcqlCredentialQuery.meta.type_values.should.deep.equal([[VC_TYPE]]);
    });

    it('should require the values of every "type" claim', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          claims: [
            {path: ['type', null], values: ['VerifiableCredential']},
            {path: ['type', null], values: ['ExampleCredential']}
          ]
        }
      });
      queries.map(q => q.example).should.deep.equal([
        {type: ['VerifiableCredential', 'ExampleCredential']}
      ]);
    });

    it('should add each "one of" value to the required types', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          claims: [
            {path: ['type', null], values: ['VerifiableCredential']},
            {path: ['type', null], values: ['A', 'B']}
          ]
        }
      });
      queries.map(q => q.example).should.deep.equal([
        {type: ['VerifiableCredential', 'A']},
        {type: ['VerifiableCredential', 'B']}
      ]);
    });

    it('should combine several "one of" type claims', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          claims: [
            {path: ['type', null], values: ['A', 'B']},
            {path: ['type', null], values: ['C', 'D']}
          ]
        }
      });
      queries.map(q => q.example.type).should.deep.equal([
        ['A', 'C'], ['A', 'D'], ['B', 'C'], ['B', 'D']
      ]);
    });

    it('should make a group per "one of" type value', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials: [{
            id: 'id',
            format: 'ldp_vc',
            claims: [{path: ['type', null], values: ['IdCredential']}]
          }, {
            id: 'degree',
            format: 'ldp_vc',
            claims: [{
              path: ['type', null], values: ['BachelorDegree', 'MasterDegree']
            }]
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

  describe('DCQL "one of" => alternatives', () => {
    it('should read each "type" claim value as an alternative', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          claims: [
            {path: ['type', null], values: ['ExampleCredential', 'Other']},
            {path: ['credentialSubject', 'name']}
          ]
        }
      });
      queries.map(q => q.example).should.deep.equal([
        {type: ['ExampleCredential'], credentialSubject: {name: ''}},
        {type: ['Other'], credentialSubject: {name: ''}}
      ]);
    });

    it('should keep a single "type" claim value', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          claims: [{path: ['type', null], values: ['ExampleCredential']}]
        }
      });
      queries.map(q => q.example).should.deep.equal([
        {type: ['ExampleCredential']}
      ]);
    });

    it('should read each claim set as an alternative', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          claims: [
            {id: 'name', path: ['credentialSubject', 'name']},
            {id: 'email', path: ['credentialSubject', 'email']},
            {id: 'phone', path: ['credentialSubject', 'phone']}
          ],
          claim_sets: [['name'], ['email', 'phone']]
        }
      });
      queries.map(q => q.example).should.deep.equal([
        {credentialSubject: {name: ''}},
        {credentialSubject: {email: '', phone: ''}}
      ]);
    });

    it('should combine claim sets and "type" claim values', async () => {
      const queries = _toQueryByExampleQueries({
        dcqlCredentialQuery: {
          id: 'x',
          format: 'ldp_vc',
          claims: [
            {id: 'type', path: ['type', null], values: ['A', 'B']},
            {id: 'name', path: ['credentialSubject', 'name']},
            {id: 'email', path: ['credentialSubject', 'email']}
          ],
          claim_sets: [['type', 'name'], ['type', 'email']]
        }
      });
      queries.map(q => q.example).should.deep.equal([
        {credentialSubject: {name: ''}, type: ['A']},
        {credentialSubject: {name: ''}, type: ['B']},
        {credentialSubject: {email: ''}, type: ['A']},
        {credentialSubject: {email: ''}, type: ['B']}
      ]);
    });

    it('should make a group per claim set', async () => {
      const groupMap = dcqlQueryToVprGroups({
        dcql_query: {
          credentials: [{
            id: 'x',
            format: 'ldp_vc',
            claims: [
              {id: 'name', path: ['credentialSubject', 'name']},
              {id: 'email', path: ['credentialSubject', 'email']}
            ],
            claim_sets: [['name'], ['email']]
          }]
        }
      });
      const groups = [...groupMap.values()].map(group => group
        .get('QueryByExample').map(q => q.credentialQuery.example));
      groups.should.deep.equal([
        [{credentialSubject: {name: ''}}],
        [{credentialSubject: {email: ''}}]
      ]);
    });

    it('should throw on an empty claim set or unknown claim ID', async () => {
      for(const claim_sets of [[], [[]], [['unknown']], [['a'], ['unknown']]]) {
        const dcqlCredentialQuery = {
          id: 'x',
          format: 'ldp_vc',
          claims: [{id: 'a', path: ['credentialSubject', 'a']}],
          claim_sets
        };
        const fns = [
          () => dcqlQueryToVprGroups({
            dcql_query: {credentials: [dcqlCredentialQuery]}
          }),
          () => dcqlCredentialQueryToJsonPointerMap({dcqlCredentialQuery})
        ];
        for(const fn of fns) {
          let err;
          try {
            fn();
          } catch(e) {
            err = e;
          }
          expect(err).to.exist;
          err.name.should.equal('DataError');
        }
      }
    });

    it('should apply "maxGroups" to "type" claim values', async () => {
      const values = Array.from({length: 25}, (_, i) => `Type${i}`);
      const dcql_query = {
        credentials: [{
          id: 'x',
          format: 'ldp_vc',
          claims: [{path: ['type', null], values}]
        }]
      };
      dcqlQueryToVprGroups({dcql_query, maxGroups: 25}).size
        .should.equal(25);
    });

    it('should throw when there are too many groups', async () => {
      const dcql_query = {
        credentials: ['a', 'b'].map(id => ({
          id,
          format: 'ldp_vc',
          claims: [{path: ['type', null], values: ['A', 'B', 'C', 'D', 'E']}]
        }))
      };
      // 5 x 5 = 25 groups
      let err;
      try {
        dcqlQueryToVprGroups({dcql_query});
      } catch(e) {
        err = e;
      }
      expect(err).to.exist;
      err.name.should.equal('NotSupportedError');
      dcqlQueryToVprGroups({dcql_query, maxGroups: 25}).size
        .should.equal(25);
    });
  });
});
