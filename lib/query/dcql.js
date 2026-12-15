/*!
 * Copyright (c) 2025-2026 Digital Bazaar, Inc.
 */
import {
  assertMaxGroups, fromJsonPointerMap, isNumber, MAX_GROUPS, product,
  toIntegerIfInteger, toJsonPointerMap
} from './util.js';
import {createNamedError} from '../util.js';
import {exampleToJsonPointerMap} from './queryByExample.js';
import jsonpointer from 'json-pointer';

const MDOC_MDL = 'org.iso.18013.5.1.mDL';

export function dcqlQueryToVprGroups({
  dcql_query, maxGroups = MAX_GROUPS
} = {}) {
  const {credentials = []} = dcql_query;
  let {credential_sets: credentialSets} = dcql_query;
  if(!credentialSets) {
    credentialSets = [{
      options: [credentials.map(q => q.id)]
    }];
  }

  // convert `credentials` into a map based on `ID`
  const credentialQueryMap = new Map(credentials.map(
    query => [query.id, query]));

  // every required credential set must be satisfied ("AND") and any one of
  // its options satisfies it ("OR"), so each combination of one option from
  // every required set becomes a separate output group; optional credential
  // sets are not expressible in a VPR and are skipped, unless every set is
  // optional, in which case each of their options is an alternative
  const requiredSets = credentialSets.filter(set => set.required !== false);
  const optionLists = requiredSets.length > 0 ?
    requiredSets.map(set => set.options) :
    [credentialSets.flatMap(set => set.options)];

  // output group map
  const groupMap = new Map();
  const options = product({lists: optionLists, maxGroups});
  for(const option of options) {
    // a credential query may convert to alternative `QueryByExample` queries,
    // so each combination of alternatives also becomes a separate group
    const ids = [...new Set(option.flat())];
    const alternatives = ids.map(id => {
      const dcqlCredentialQuery = credentialQueryMap.get(id);
      if(!dcqlCredentialQuery) {
        throw createNamedError({
          message: `Unknown credential query ID "${id}" in "credential_sets".`,
          name: 'DataError'
        });
      }
      return _toQueryByExampleQueries({dcqlCredentialQuery, maxGroups});
    });
    for(const credentialQueries of product({lists: alternatives, maxGroups})) {
      assertMaxGroups({count: groupMap.size + 1, maxGroups});
      const groupId = crypto.randomUUID();
      const queries = credentialQueries.map(credentialQuery => ({
        type: 'QueryByExample',
        group: groupId,
        credentialQuery
      }));
      groupMap.set(groupId, new Map([['QueryByExample', queries]]));
    }
  }
  return groupMap;
}

export function dcqlCredentialQueryToJsonPointerMap({
  dcqlCredentialQuery
} = {}) {
  const maps = _toQueryByExampleQueries({dcqlCredentialQuery})
    .map(queryByExample => exampleToJsonPointerMap(queryByExample));
  // alternatives are expressed as a set of maps, any of which may match
  return maps.length === 1 ? maps[0] : new Set(maps);
}

export function vprGroupsToDcqlQuery({groupMap, options = {}} = {}) {
  // if there is any DCQL query, return it as-is
  const groups = [...groupMap.values()];
  let dcqlQuery = groups
    .filter(g => g.has('DigitalCredentialQueryLanguage'))
    .map(g => g.get('DigitalCredentialQueryLanguage'))
    .at(-1);
  if(dcqlQuery) {
    return dcqlQuery;
  }

  // convert all `QueryByExample` queries to a single DCQL query
  const {nullyifyArrayIndices = false} = options;
  dcqlQuery = {};
  const credentials = [];
  const credentialSets = [{options: []}];

  // note: same group ID is logical "AND" and different group ID is "OR"
  for(const queries of groups) {
    // only `QueryByExample` is convertible
    const queryByExamples = queries.get('QueryByExample');
    if(!(queryByExamples?.length > 0)) {
      continue;
    }

    // for each `QueryByExample`, add another option
    const option = [];
    for(const queryByExample of queryByExamples) {
      // should only be one `credentialQuery` but handle each one as a new
      // DCQL credential query
      const all = Array.isArray(queryByExample.credentialQuery) ?
        queryByExample.credentialQuery : [queryByExample.credentialQuery];
      for(const credentialQuery of all) {
        const result = _fromQueryByExampleQuery({
          credentialQuery, nullyifyArrayIndices
        });
        credentials.push(result);
        // DCQL credential set "option" includes all queries in the "AND" group
        option.push(result.id);
      }
    }

    // add "option" as another "OR" in the DCQL "options"
    credentialSets[0].options.push(option);
  }

  if(credentials.length > 0) {
    dcqlQuery.credentials = credentials;
  }
  if(credentialSets[0].options?.length > 0) {
    dcqlQuery.credential_sets = credentialSets;
  }

  return dcqlQuery;
}

// returns the claims for each claim set ("one of") or just the claims if
// there are no claim sets; throws if a claim set is empty or has an unknown
// claim ID, as ignoring these would produce a query that matches more
// credentials than requested
function _getClaimSets({dcqlCredentialQuery}) {
  const {claims, claim_sets: claimSets} = dcqlCredentialQuery;
  if(!Array.isArray(claimSets)) {
    return [claims];
  }
  if(claimSets.length === 0 || claimSets.some(ids => !(ids?.length > 0))) {
    throw createNamedError({
      message: '"claim_sets" and each claim set in it must not be empty.',
      name: 'DataError'
    });
  }
  const claimMap = new Map(claims?.map(claim => [claim.id, claim]));
  return claimSets.map(ids => ids.map(id => {
    const claim = claimMap.get(id);
    if(!claim) {
      throw createNamedError({
        message: `Unknown claim ID "${id}" in "claim_sets".`,
        name: 'DataError'
      });
    }
    return claim;
  }));
}

// returns whether a DCQL claim is a `type` claim with more than one
// candidate value (its `values` are "one of")
function _isOneOfTypeClaim(claim) {
  return _isTypeArrayPath(claim?.path) && claim.values?.length > 1;
}

// returns whether a DCQL claim path selects any element of a top-level `type`
function _isTypeArrayPath(path) {
  return path?.length === 2 && path[0] === 'type' && path[1] === null;
}

function _getAcceptedEnvelopes(acceptedEnvelopes) {
  // array elements can be '<mediaType>' or {mediaType: '<mediaType>', ...}
  return acceptedEnvelopes
    ?.filter(e => e && (typeof e === 'string' || e.mediaType))
    ?.map(e => typeof e === 'string' ? {mediaType: e} : e) ?? [];
}

// exported for testing purposes only
export function _fromQueryByExampleQuery({
  credentialQuery, nullyifyArrayIndices = false
}) {
  const result = {
    id: crypto.randomUUID(),
    format: 'ldp_vc',
    meta: {
      type_values: [
        ['https://www.w3.org/2018/credentials#VerifiableCredential']
      ]
    }
  };
  if(credentialQuery?.reason) {
    result.meta.reason = credentialQuery.reason;
  }

  const {example = {}} = credentialQuery ?? {};

  // determine credential format
  const acceptedEnvelopes = _getAcceptedEnvelopes(
    credentialQuery.acceptedEnvelopes);
  if(acceptedEnvelopes.length > 0) {
    const map = new Map(acceptedEnvelopes.map(e => [e.mediaType, e]));
    if(map.has('application/jwt')) {
      result.format = 'jwt_vc_json';
    } else if(map.has('application/mdl')) {
      // note: `application/mdl` is deprecated, `application/mdoc` is preferred
      result.format = 'mso_mdoc';
      result.meta = {doctype_value: MDOC_MDL};
    } else if(map.has('application/mdoc')) {
      result.format = 'mso_mdoc';
      // if `meta?.docType` is erroneously omitted, guess mDL, a docType is
      // required for conversion to DCQL
      const e = map.get('application/mdoc');
      result.meta = {doctype_value: e.meta?.docType ?? MDOC_MDL};
    } else if(map.has('application/dc+sd-jwt')) {
      result.format = 'dc+sd-jwt';
      result.meta = {vct_values: []};
      if(Array.isArray(example?.type)) {
        result.meta.vct_values.push(...example.type);
      } else if(typeof example.type === 'string') {
        result.meta.vct_values.push(example.type);
      }
    }
  }

  // convert `example` into json pointers and walk to produce DCQL claim paths
  const pointers = toJsonPointerMap({obj: example, flat: true});
  const pathsMap = new Map();
  for(const [pointer, value] of pointers) {
    // parse path into DCQL path w/ numbers for array indexes
    let path = jsonpointer.parse(pointer).map(toIntegerIfInteger);

    // special process non-`@context` paths to convert some array indexes
    // to DCQL `null` (which means "any" index)
    if(path[0] !== '@context') {
      if(nullyifyArrayIndices) {
        // brute force convert every array index to `null` by request
        path = path.map(p => isNumber(p) ? null : p);
      } else if(isNumber(path.at(-1)) && !isNumber(path.at(-2))) {
        // when a pointer terminates at an array element it means candidate
        // matching values are expressed in the `example`, so make sure to
        // share the path for all candidates
        path[path.length - 1] = null;
      }
    }

    // compile processed path back to a key to consolidate `values`
    const key = jsonpointer.compile(path.map(p => p === null ? 'null' : p));

    // create shared entry for path and candidate matching values
    let entry = pathsMap.get(key);
    if(!entry) {
      entry = {path, valueSet: new Set()};
      pathsMap.set(key, entry);
    }

    // add any non-QueryByExample-wildcard as a DCQL candidate match value
    if(!(value === '' || value instanceof Map || value instanceof Set)) {
      entry.valueSet.add(value);
    }
  }

  // produce DCQL `claims`
  const claims = [...pathsMap.values()].flatMap(({path, valueSet}) => {
    // every `type` value is required ("all of"), but multiple `values` in one
    // claim are candidates ("one of"), so write one claim per `type` value;
    // each claim points at a different array element
    if(_isTypeArrayPath(path) && valueSet.size > 1) {
      return [...valueSet].map(value => ({path, values: [value]}));
    }
    const claim = {path};
    if(valueSet.size > 0) {
      claim.values = [...valueSet];
    }
    return [claim];
  });

  if(claims.length > 0) {
    result.claims = claims;
  }

  return result;
}

// exported for testing purposes only; returns one `QueryByExample` query for
// each alternative ("one of") in a DCQL credential query: each claim set,
// and within it each combination of one candidate value from every `type`
// claim with more than one value; the chosen values are added to the types
// from single-value `type` claims, which are all required ("all of")
export function _toQueryByExampleQueries({dcqlCredentialQuery, maxGroups}) {
  const queries = [];
  for(const claims of _getClaimSets({dcqlCredentialQuery})) {
    const oneOfClaims = claims?.filter(_isOneOfTypeClaim) ?? [];
    const credentialQuery = _toQueryByExampleQuery({
      dcqlCredentialQuery: {
        ...dcqlCredentialQuery,
        claims: claims?.filter(claim => !_isOneOfTypeClaim(claim))
      }
    });
    if(oneOfClaims.length === 0) {
      queries.push(credentialQuery);
      continue;
    }
    // ignore a wildcard (`''`) `type`
    const allOfTypes = [credentialQuery.example?.type ?? []].flat()
      .filter(t => typeof t === 'string' && t !== '');
    const lists = oneOfClaims.map(claim => claim.values);
    for(const choice of product({lists, maxGroups})) {
      const alternative = structuredClone(credentialQuery);
      alternative.example = {
        ...alternative.example,
        type: [...new Set([...allOfTypes, ...choice])]
      };
      queries.push(alternative);
    }
  }
  return queries;
}

// exported for testing purposes only
export function _toQueryByExampleQuery({dcqlCredentialQuery}) {
  // convert DCQL credential query to pointers
  const pointers = new Map();
  const {format, meta, claims = []} = dcqlCredentialQuery;
  for(const claim of claims) {
    const {values} = claim;

    // a trailing `null` in a path means `values` should be treated as a set
    // of candidates inside an array value at path-1
    const path = claim.path?.at(-1) === null ?
      claim.path.slice(0, -1) : claim.path;

    // convert `null` path tokens to an index; assume the use of `null` will
    // not be combined with any other index
    const pointer = jsonpointer.compile(path.map(p => p === null ? '0' : p));
    if(!values) {
      pointers.set(pointer, '');
    } else if(_isTypeArrayPath(claim.path) &&
      pointers.get(pointer) instanceof Set) {
      // each `type` claim points at a different array element and every one
      // must match, so combine their `values` ("all of")
      values.forEach(v => pointers.get(pointer).add(v));
    } else if(values.length === 1 && claim.path.at(-1) !== null) {
      // convert a single choice for a non-array value to a primitive
      pointers.set(pointer, values[0]);
    } else {
      pointers.set(pointer, new Set(values));
    }
  }

  const credentialQuery = {};
  if(meta?.reason) {
    credentialQuery.reason = meta.reason;
  }

  // convert pointers to example object
  credentialQuery.example = fromJsonPointerMap({map: pointers});

  if(format === 'jwt_vc_json') {
    credentialQuery.acceptedEnvelopes = ['application/jwt'];
  } else if(format === 'mso_mdoc') {
    if(meta?.doctype_value) {
      credentialQuery.acceptedEnvelopes = [{
        mediaType: 'application/mdoc',
        meta: {docType: meta.doctype_value}
      }];
    } else {
      credentialQuery.acceptedEnvelopes = ['application/mdoc'];
    }
    // include deprecated `application/mdl` media type as appropriate
    if(meta?.doctype_value === MDOC_MDL) {
      credentialQuery.acceptedEnvelopes.push('application/mdl');
    }
  } else if(format === 'dc+sd-jwt') {
    // FIXME: consider adding `vct_values` as params
    credentialQuery.acceptedEnvelopes = ['application/dc+sd-jwt'];
  }

  return credentialQuery;
}
