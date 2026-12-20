/**
 * Decoupled UI event dispatcher & lock-cleanup registry.
 *
 * Feature modules register their own `data-action` handlers, `data-change` handlers,
 * and `onLockWipe` hooks rather than stuffing hundreds of imports into `main.js`.
 */
const actionRegistry = new Map();
const changeRegistry = new Map();
const deleteNoEnterActions = new Set();
const wipeHooks = new Set();

export function registerActions(map) {
  for (const [name, handler] of Object.entries(map)) {
    actionRegistry.set(name, handler);
  }
}

export function registerChanges(map) {
  for (const [name, handler] of Object.entries(map)) {
    changeRegistry.set(name, handler);
  }
}

export function registerDeleteNoEnter(actionNames) {
  for (const name of actionNames) {
    deleteNoEnterActions.add(name);
  }
}

export function registerWipeHook(fn) {
  wipeHooks.add(fn);
  return () => wipeHooks.delete(fn);
}

export function getActionHandler(name) {
  return actionRegistry.get(name) || null;
}

export function getChangeHandler(name) {
  return changeRegistry.get(name) || null;
}

export function isDeleteNoEnterAction(name) {
  return deleteNoEnterActions.has(name);
}

export function runWipeHooks() {
  for (const fn of wipeHooks) {
    try {
      fn();
    } catch {
      // Never abort console lock cleanup because of a single widget hook.
    }
  }
}
