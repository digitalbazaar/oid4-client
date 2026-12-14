/*!
 * Copyright (c) 2022-2026 Digital Bazaar, Inc. All rights reserved.
 */
import {assert} from '../util.js';
import jsonpointer from 'json-pointer';

// default maximum number of alternative VPR groups to produce when converting
// "one of" query expressions (each combination of choices is a group)
export const MAX_GROUPS = 20;

export function fromJsonPointerMap({map} = {}) {
  assert(map, 'map', Map);
  return _fromPointers({map});
}

// returns every combination of one element from each list; throws a
// `NotSupportedError` if there would be more than `maxGroups` combinations
export function product({lists, maxGroups = MAX_GROUPS} = {}) {
  let combinations = [[]];
  for(const list of lists) {
    combinations = combinations.flatMap(
      combination => list.map(element => [...combination, element]));
    assertMaxGroups({count: combinations.length, maxGroups});
  }
  return combinations;
}

// throws a `NotSupportedError` if `count` groups is more than `maxGroups`
export function assertMaxGroups({count, maxGroups = MAX_GROUPS} = {}) {
  if(count > maxGroups) {
    const error = new Error(
      `Query alternatives produce more than ${maxGroups} groups.`);
    error.name = 'NotSupportedError';
    throw error;
  }
}

export function isNumber(x) {
  return typeof toIntegerIfInteger(x) === 'number';
}

export function isObject(x) {
  return x && typeof x === 'object' && !Array.isArray(x);
}

export function resolvePointer(obj, pointer) {
  if(pointer === '/') {
    return obj;
  }
  try {
    return jsonpointer.get(obj, pointer);
  } catch(e) {
    return undefined;
  }
}

// produces a map of deep pointers to primitives and sets; the values in each
// set share the same pointer value and if any value in the set is an object,
// it becomes a new map of deep pointers from that starting place; the pointer
// value for an empty objects will be an empty map
export function toJsonPointerMap({obj, flat = false} = {}) {
  assert(obj, 'obj', 'object');
  return _toPointers({cursor: obj, map: new Map(), flat});
}

export function toIntegerIfInteger(x) {
  if(typeof x === 'string') {
    const i = parseInt(x, 10);
    return i.toString() === x ? i : x;
  }
  return x;
}

function _fromPointers({map} = {}) {
  const result = {};

  for(const [pointer, value] of map) {
    // convert any non-primitive values
    let val = value;
    if(value instanceof Map) {
      val = _fromPointers({map: value});
    } else if(value instanceof Set) {
      val = [...value].map(e => e instanceof Map ? _fromPointers({map: e}) : e);
    }

    // if root pointer is used, `value` is result
    if(pointer === '/') {
      return val;
    }

    jsonpointer.set(result, pointer, val);
  }

  return result;
}

function _toPointers({
  cursor, map, tokens = [], pointer = '/', flat = false
}) {
  if(!flat && Array.isArray(cursor)) {
    // when producing non-flat output, every array is treated as a `Set` except
    // if the pointer points at an `@context` array (this is the only ordered
    // list case)
    let container;
    let add;
    if(pointer.endsWith('/@context')) {
      container = [];
      add = container.push;
    } else {
      container = new Set();
      add = container.add;
    }
    add = add.bind(container);
    // result is `container` if `map` is defined, if not, then case is
    // array of arrays and result is a new map
    const result = map ? container : (map = new Map());
    map.set(pointer, container);
    for(const element of cursor) {
      // reset map, tokens, and pointer for array elements
      add(_toPointers({cursor: element, flat}));
    }
    return result;
  }
  if(cursor !== null && typeof cursor === 'object') {
    map = map ?? new Map();
    const entries = Object.entries(cursor);
    if(entries.length === 0) {
      // ensure empty object / array case is represented
      map.set(pointer, Array.isArray(cursor) ? new Set() : new Map());
    }
    for(const [token, value] of entries) {
      tokens.push(String(token));
      pointer = jsonpointer.compile(tokens);
      _toPointers({cursor: value, map, tokens, pointer, flat});
      tokens.pop();
    }
    return map;
  }
  map?.set(pointer, cursor);
  return cursor;
}
