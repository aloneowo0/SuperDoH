import { library as library0 } from "../../lib/dns/index.js";
import { library as library1 } from "../../lib/ech/index.js";

export const libraries = new Map(/** @type {Array<[string, unknown]>} */ ([
  ["dns", library0],
  ["ech", library1],
]));
export const libraryOperations = new Map([
  ["dns", Object.freeze(["answer","query","addRecords","removeRecords","replaceRecords","setTtl","setRecordName","rewriteQuery"])],
  ["ech", Object.freeze(["loadEch","queryEch","probeEch","applyEch"])],
]);
export const libraryServices = new Map([
  ["dns", Object.freeze(["currentQuery","query","applyEch"])],
  ["ech", Object.freeze([])],
]);
export const libraryResources = new Map([
  ["dns", Object.freeze(["upstreams","cache","ecs"])],
  ["ech", Object.freeze([])],
]);
