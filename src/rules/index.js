import { secretRules } from './secrets.js';
import { injectionRules } from './injection.js';
import { webRules } from './web.js';
import { cryptoRules } from './crypto.js';
import { filesystemRules } from './filesystem.js';
import { supplychainRules } from './supplychain.js';
import { languageRules } from './languages.js';

export const SEVERITY_RANK = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const SEVERITY_WEIGHT = {
  critical: 20,
  high: 10,
  medium: 4,
  low: 1,
  info: 0,
};

/**
 * All built-in Sinkhound security rules.
 */
export const RULES = [
  ...secretRules,
  ...injectionRules,
  ...webRules,
  ...cryptoRules,
  ...filesystemRules,
  ...supplychainRules,
  ...languageRules,
];

export const RULE_MAP = new Map(RULES.map((rule) => [rule.id, rule]));

export const CATEGORIES = [...new Set(RULES.map((r) => r.category))].sort();

/**
 * Retrieve a single rule by its ID (case-insensitive).
 * @param {string} id
 */
export function getRuleById(id) {
  if (!id) return undefined;
  return RULE_MAP.get(String(id).trim().toUpperCase());
}

/**
 * Filter rules by severity, category, include IDs, or exclude IDs.
 * @param {object} [filters]
 * @param {string} [filters.minSeverity='info']
 * @param {string[]} [filters.categories]
 * @param {string[]} [filters.includeRules]
 * @param {string[]} [filters.excludeRules]
 */
export function getRules(filters = {}) {
  const {
    minSeverity = 'info',
    categories = null,
    includeRules = null,
    excludeRules = null,
  } = filters;

  const minRank = SEVERITY_RANK[String(minSeverity).toLowerCase()] ?? 0;
  const catSet = categories && categories.length > 0
    ? new Set(categories.map((c) => c.toLowerCase()))
    : null;
  const incSet = includeRules && includeRules.length > 0
    ? new Set(includeRules.map((id) => id.toUpperCase()))
    : null;
  const excSet = excludeRules && excludeRules.length > 0
    ? new Set(excludeRules.map((id) => id.toUpperCase()))
    : null;

  return RULES.filter((rule) => {
    if ((SEVERITY_RANK[rule.severity] ?? 0) < minRank) return false;
    if (catSet && !catSet.has(rule.category.toLowerCase())) return false;
    if (incSet && !incSet.has(rule.id)) return false;
    if (excSet && excSet.has(rule.id)) return false;
    return true;
  });
}
