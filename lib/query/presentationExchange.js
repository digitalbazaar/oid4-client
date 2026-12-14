/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import {
  MAX_GROUPS, product, resolvePointer, toJsonPointerMap
} from './util.js';
import {exampleToJsonPointerMap} from './queryByExample.js';
import {JSONPath} from 'jsonpath-plus';
import jsonpointer from 'json-pointer';

const MDOC_MDL = 'org.iso.18013.5.1.mDL';
const VALUE_TYPES = new Set(['string', 'number', 'boolean']);
const SUPPORTED_JWT_ALGS = ['EdDSA', 'Ed25519', 'ES256', 'ES384'];

export function presentationDefinitionToVprGroups({
  presentation_definition, strict = false, maxGroups = MAX_GROUPS
} = {}) {
  const {input_descriptors: inputDescriptors} = presentation_definition;

  // without (supported) submission requirements, every input descriptor
  // converts to a `QueryByExample` query in one group (an "AND"); otherwise,
  // each combination of the input descriptors that satisfies every submission
  // requirement becomes a separate group (an "OR")
  const choices = _getSubmissionChoices({
    inputDescriptors,
    submissionRequirements: presentation_definition.submission_requirements,
    strict
  });
  const combinations = choices ?
    product({lists: choices, maxGroups}).map(c => [...new Set(c.flat())]) :
    [inputDescriptors];

  // output group map; a single group uses the `undefined` group ID
  const groupMap = new Map();
  for(const descriptors of combinations) {
    const groupId = combinations.length === 1 ?
      undefined : crypto.randomUUID();
    const queries = descriptors.map(inputDescriptor => {
      const query = {
        type: 'QueryByExample',
        credentialQuery: _toQueryByExampleQuery({inputDescriptor, strict})
      };
      if(groupId !== undefined) {
        query.group = groupId;
      }
      return query;
    });
    groupMap.set(groupId, new Map([['QueryByExample', queries]]));
  }
  return groupMap;
}

export function inputDescriptorToJsonPointerMap({inputDescriptor} = {}) {
  const queryByExample = _toQueryByExampleQuery({inputDescriptor});
  return exampleToJsonPointerMap(queryByExample);
}

export function vprGroupsToPresentationDefinition({
  groupMap, prefixJwtVcPath
} = {}) {
  const input_descriptors = [];
  const presentationDefinition = {
    id: crypto.randomUUID(),
    input_descriptors
  };

  // in VPR, each group is an 'AND' and just one group must be selected; to
  // map this to presentation exchange groups, each `input_descriptor`
  // represents a VPR group, but they are all part of the same PR group, and
  // the `submission_requirements` will indicate that just one
  // `input_descriptor` is to be selected via `{pick: 1, count: 1}`
  let peGroupId;
  let submission_requirements;
  if(groupMap.size > 1) {
    peGroupId = crypto.randomUUID();
    submission_requirements = [{
      rule: 'pick',
      count: 1,
      from: peGroupId
    }];
  }

  // keep track of whether VPR queries express accepted cryptosuites/envelopes
  // to add this to `presentation_definition.format` at the end
  let acceptsVpJwt = false;
  let acceptsVcJwt = false;
  const ldpVpProofTypes = new Set();
  const ldpVcProofTypes = new Set();

  // note: same group ID is logical "AND" and different group ID is "OR"
  const groups = [...groupMap.values()];
  for(const queries of groups) {
    const queryByExamples = queries.get('QueryByExample') ?? [];

    // for each `QueryByExample`, add another input descriptor (for every
    // "credentialQuery" within it
    for(const queryByExample of queryByExamples) {
      // should only be one `credentialQuery` but handle each one as a new
      // input descriptor
      const all = Array.isArray(queryByExample.credentialQuery) ?
        queryByExample.credentialQuery : [queryByExample.credentialQuery];
      for(const credentialQuery of all) {
        const inputDescriptor = _fromQueryByExampleQuery({
          credentialQuery, prefixJwtVcPath
        });

        const {acceptedEnvelopes, acceptedCryptosuites} = credentialQuery;
        const envelopes = _getEnvelopes(acceptedEnvelopes);
        const cryptosuites = _getCryptosuites(acceptedCryptosuites);

        const shouldAddFormat = envelopes.length > 0 ||
          cryptosuites.length > 0;
        if(shouldAddFormat && !inputDescriptor.format) {
          inputDescriptor.format = {};
        }
        if(envelopes.some(({mediaType}) => mediaType === 'application/jwt')) {
          inputDescriptor.format.jwt_vc_json = {alg: SUPPORTED_JWT_ALGS};
          acceptsVcJwt = true;
        }
        if(envelopes.some(({mediaType}) => mediaType === 'application/mdl')) {
          inputDescriptor.format.mso_mdoc = {};
          // `inputDescriptor` MUST be `org.iso.18013.5.1.mDL` for an mDL
          // query for ecosystem compatibility
          inputDescriptor.id = MDOC_MDL;
        } else {
          const e = envelopes.find(
            ({mediaType}) => mediaType === 'application/mdoc');
          if(e) {
            inputDescriptor.format.mso_mdoc = {};
            // `inputDescriptor` MUST be `<docType>` for some queries for
            // ecosystem compatibility
            if(typeof e.meta?.docType === 'string') {
              inputDescriptor.id = e.meta.docType;
            }
          }
        }
        if(cryptosuites.length > 0) {
          inputDescriptor.format.ldp_vc = {proof_type: cryptosuites};
          for(const cryptosuite of cryptosuites) {
            ldpVcProofTypes.add(cryptosuite);
          }
        }

        if(submission_requirements) {
          inputDescriptor.group = [peGroupId];
        }

        input_descriptors.push(inputDescriptor);
      }
    }

    const didAuthentications = queries.get('DIDAuthentication') ?? [];
    for(const didAuthentication of didAuthentications) {
      const {acceptedEnvelopes, acceptedCryptosuites} = didAuthentication;
      const envelopes = _getEnvelopes(acceptedEnvelopes);
      const cryptosuites = _getCryptosuites(acceptedCryptosuites);

      if(envelopes.some(({mediaType}) => mediaType === 'application/jwt')) {
        acceptsVpJwt = true;
      }
      if(cryptosuites.length > 0) {
        for(const cryptosuite of cryptosuites) {
          ldpVpProofTypes.add(cryptosuite);
        }
      }
    }
  }

  // add `submission_requirements` if
  if(submission_requirements) {
    presentationDefinition.submission_requirements = submission_requirements;
  }

  const shouldAddFormat = acceptsVcJwt || acceptsVpJwt ||
    ldpVcProofTypes.size > 0 || ldpVpProofTypes.size > 0;
  if(shouldAddFormat && !presentationDefinition.format) {
    presentationDefinition.format = {};
  }

  if(acceptsVcJwt) {
    presentationDefinition.format.jwt_vc_json = {alg: SUPPORTED_JWT_ALGS};
  }
  if(acceptsVpJwt) {
    presentationDefinition.format.jwt_vp = {alg: SUPPORTED_JWT_ALGS};
    presentationDefinition.format.jwt_vp_json = {alg: SUPPORTED_JWT_ALGS};
  }

  if(ldpVcProofTypes.size > 0) {
    const proof_type = [...ldpVcProofTypes];
    presentationDefinition.format.ldp_vc = {proof_type};
  }
  if(ldpVpProofTypes.size > 0) {
    const proof_type = [...ldpVpProofTypes];
    presentationDefinition.format.ldp_vp = {proof_type};
  }

  return presentationDefinition;
}

// exported for backwards compatibility only
export function pathsToVerifiableCredentialPointers({paths} = {}) {
  // get only the paths inside a verifiable credential
  paths = Array.isArray(paths) ? paths : [paths];
  paths = _getVerifiableCredentialPaths(paths);
  // convert each JSON path to a JSON pointer
  return paths.map(_jsonPathToJsonPointer);
}

// returns, for each submission requirement, the lists of input descriptors
// that satisfy it: all input descriptors in its group for `rule: 'all'`, or
// each one for `rule: 'pick'` with `count: 1`; returns `undefined` if there
// are no submission requirements, or if any is unsupported (an error is
// thrown in strict mode)
function _getSubmissionChoices({
  inputDescriptors, submissionRequirements, strict
}) {
  if(!(submissionRequirements?.length > 0)) {
    return;
  }
  const choices = [];
  for(const requirement of submissionRequirements) {
    const {rule, from, count, min, max} = requirement ?? {};
    const descriptors = inputDescriptors.filter(
      inputDescriptor => inputDescriptor.group?.includes(from));
    const supported = typeof from === 'string' && descriptors.length > 0 &&
      requirement.from_nested === undefined &&
      min === undefined && max === undefined &&
      ((rule === 'all' && count === undefined) ||
        (rule === 'pick' && count === 1));
    if(!supported) {
      if(strict) {
        const error = new Error(
          'Unsupported "submission_requirements"; only "all" and "pick" ' +
          'with "count: 1" are supported.');
        error.name = 'NotSupportedError';
        throw error;
      }
      return;
    }
    choices.push(rule === 'all' ?
      [descriptors] : descriptors.map(inputDescriptor => [inputDescriptor]));
  }
  return choices;
}

function _filterToValue({filter, strict = false}) {
  /* Each `filter` has a JSON Schema object. In recognition of the fact that
  a query must be usable by common database engines (including perhaps
  encrypted cloud databases) and of the fact that each JSON Schema object will
  come from an untrusted source (and could have malicious regexes, etc.), only
  simple JSON Schema types are supported:

  simple type filters (`string`/`number`/`boolean`/`object`): with `const` or
    `enum`, `format` is not supported and `pattern` has partial support as it
    will be treated as a simple string not a regex; regex is a DoS attack
    vector

  `array`: with `contains` where uses a simple type filter

  `allOf`: supported only with the above schemas present in it.

  */
  let value;

  const {type} = filter;
  if(type === 'array') {
    if(filter.contains) {
      if(Array.isArray(filter.contains)) {
        return filter.contains.map(filter => _filterToValue({filter, strict}));
      }
      return _filterToValue({filter: filter.contains, strict});
    }
    if(Array.isArray(filter.allOf) && filter.allOf.every(f => f.contains)) {
      return filter.allOf.map(
        f => _filterToValue({filter: f.contains, strict}));
    }
    if(strict) {
      throw new Error(
        'Unsupported filter; array filters must use "allOf" and/or ' +
        '"contains" with a simple type filter.');
    }
    return value;
  }
  if(VALUE_TYPES.has(type) || type === 'object' || type === undefined) {
    if(filter.const !== undefined) {
      value = filter.const;
    } else if(filter.pattern) {
      value = filter.pattern;
    } else if(filter.enum) {
      value = filter.enum.slice();
    } else if(filter.type === 'object') {
      value = {};
    } else if(strict && type === 'string') {
      throw new Error(
        'Unsupported filter; string filters must use "const" or "pattern".');
    }
    return value;
  }
  if(strict) {
    throw new Error(`Unsupported filter type "${type}".`);
  }
}

// exported for testing purposes only
export function _fromQueryByExampleQuery({credentialQuery, prefixJwtVcPath}) {
  // determine `prefixJwtVcPath` default:
  // if `credentialQuery` specifies `acceptedEnvelopes: ['application/jwt']`,
  // then default `prefixJwtVcPath` to `true`
  const envelopes = credentialQuery.acceptedEnvelopes
    ?.filter(e => e && (typeof e === 'string' || e.mediaType))
    .map(e => typeof e === 'string' ? e : e.mediaType);
  if(prefixJwtVcPath === undefined && envelopes?.includes('application/jwt')) {
    prefixJwtVcPath = true;
  }

  const fields = [];
  const inputDescriptor = {
    id: crypto.randomUUID(),
    constraints: {fields}
  };
  if(credentialQuery?.reason) {
    inputDescriptor.purpose = credentialQuery?.reason;
  }

  // convert `example` into json pointers
  const {example = {}} = credentialQuery || {};
  const pointers = toJsonPointerMap({obj: example});

  // walk pointers and produce fields
  for(const [pointer, value] of pointers) {
    const path = jsonpointer.parse(pointer);

    const field = {
      path: [
        JSONPath.toPathString(['$', ...path])
      ]
    };
    // include 'vc' path for queries against JWT payloads instead of VCs
    if(prefixJwtVcPath) {
      field.path.push(JSONPath.toPathString(['$', 'vc', ...path]));
    }

    if(Array.isArray(value) || value instanceof Set) {
      field.filter = {
        type: 'array',
        allOf: [...value].map(value => ({
          contains: _primitiveValueToFilter(value)
        }))
      };
    } else {
      field.filter = _primitiveValueToFilter(value);
    }

    fields.push(field);
  }

  return inputDescriptor;
}

function _getVerifiableCredentialPaths(paths) {
  // remove any paths that start with what would be present in a
  // presentation submission and adjust any paths that would be part of a
  // JWT-secured VC, such that only actual VC paths remain
  const removed = paths.filter(p => !_isPresentationSubmissionPath(p));
  return [...new Set(removed.map(p => {
    if(_isJWTPath(p)) {
      return '$' + p.slice('$.vc'.length);
    }
    if(_isSquareJWTPath(p)) {
      return '$' + p.slice('$[\'vc\']'.length);
    }
    return p;
  }))];
}

function _isPresentationSubmissionPath(path) {
  return path.startsWith('$.verifiableCredential[') ||
    path.startsWith('$.vp.') ||
    path.startsWith('$[\'verifiableCredential') || path.startsWith('$[\'vp');
}

function _isJWTPath(path) {
  return path.startsWith('$.vc.');
}

function _isSquareJWTPath(path) {
  return path.startsWith('$[\'vc\']');
}

function _jsonPathToJsonPointer(jsonPath) {
  return JSONPath.toPointer(JSONPath.toPathArray(jsonPath));
}

function _toQueryByExampleQuery({inputDescriptor, strict = false}) {
  // every input descriptor must have an `id`
  if(typeof inputDescriptor?.id !== 'string') {
    throw new TypeError('Input descriptor "id" must be a string.');
  }

  const example = {};
  const credentialQuery = {example};
  if(inputDescriptor.purpose) {
    credentialQuery.reason = inputDescriptor.purpose;
  }

  /* Note: Each input descriptor object is currently mapped to a single example
  query. If multiple possible path values appear for a single field, these will
  be mapped to multiple properties in the example which may or may not be what
  is intended. This behavior could be changed in a future revision if it
  becomes clear there is a better approach. */

  const fields = inputDescriptor.constraints?.fields || [];
  for(const field of fields) {
    const {path, filter, optional} = field;
    // skip optional fields
    if(optional === true) {
      continue;
    }

    try {
      // each field must have a `path` (which can be a string or an array)
      if(!(Array.isArray(path) || typeof path === 'string')) {
        throw new TypeError(
          'Input descriptor field "path" must be a string or array.');
      }

      // process any filter
      let value = '';
      if(filter !== undefined) {
        value = _filterToValue({filter, strict});
      }
      // no value understood, skip field
      if(value === undefined) {
        continue;
      }
      // normalize value to array
      const originalValue = value;
      if(!Array.isArray(value)) {
        value = [value];
      }

      // get JSON pointers for every path inside a verifiable credential
      const pointers = pathsToVerifiableCredentialPointers({paths: path});

      // add values at each path, converting to an array / appending as needed
      for(const pointer of pointers) {
        const existing = resolvePointer(example, pointer);
        if(existing === undefined) {
          jsonpointer.set(example, pointer, originalValue);
          continue;
        }

        if(Array.isArray(existing)) {
          if(!existing.includes(value)) {
            existing.push(...value);
          }
        } else if(existing !== value) {
          jsonpointer.set(example, pointer, [existing, ...value]);
        }
      }
    } catch(cause) {
      const id = field.id || (JSON.stringify(field).slice(0, 50) + ' ...');
      const error = new Error(
        `Could not process input descriptor field: "${id}".`, {cause});
      error.field = field;
      throw error;
    }
  }

  return credentialQuery;
}

function _primitiveValueToFilter(value) {
  const filter = {
    type: typeof value
  };
  if(VALUE_TYPES.has(filter.type)) {
    /* The `QueryByExample` query language uses the empty string as a
    "wildcard" to request any value for a given property. Therefore, the empty
    string is given special treatment here to match these semantics when
    converting to PE. This is done by omitting the `const` constraint as it
    would erroneously cause an equality check against the empty string. */
    if(filter.type === 'string' && value === '') {
      return filter;
    }
    filter.const = value;
  } else {
    // default to `object`
    filter.type = 'object';
  }
  return filter;
}

function _getCryptosuites(acceptedCryptosuites) {
  // array elements can be '<cryptosuite>' or {cryptosuite: '<cryptosuite>'}
  return acceptedCryptosuites
    ?.filter(e => e && (typeof e === 'string' || e.cryptosuite))
    ?.map(e => typeof e === 'string' ? e : e.cryptosuite) ?? [];
}

function _getEnvelopes(acceptedEnvelopes) {
  // array elements can be '<mediaType>' or {mediaType: '<mediaType>', ...}
  return acceptedEnvelopes
    ?.filter(e => e && (typeof e === 'string' || e.mediaType))
    ?.map(e => typeof e === 'string' ? {mediaType: e} : e) ?? [];
}
