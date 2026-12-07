'use strict';

/*
 * trace_strcmp.js -- log every strcmp() call, including both operands.
 *
 * Usage:
 *   frida -f ./target/build/vault -l hooks/trace_strcmp.js -q -t 2 -- wrong-license
 *
 * `-t 2` gives the CLI time to flush the final console.log lines after the
 * target exits.
 *
 * This script is read-only: it never changes the return value, so the
 * target still reaches its normal ACCESS DENIED branch. The point is the
 * leak: the compiled-in license secret shows up as an argument.
 */

function resolveGlobal(name) {
  if (typeof Module.getGlobalExportByName === 'function') {
    return Module.getGlobalExportByName(name);
  }
  if (typeof Module.findExportByName === 'function') {
    const address = Module.findExportByName(null, name);
    if (address !== null) {
      return address;
    }
  }
  for (const module of Process.enumerateModules()) {
    let address = null;
    if (typeof module.getExportByName === 'function') {
      address = module.getExportByName(name);
    } else if (typeof module.findExportByName === 'function') {
      address = module.findExportByName(name);
    }
    if (address !== null) {
      return address;
    }
  }
  throw new Error('symbol not found: ' + name);
}

function readCString(pointer) {
  try {
    return pointer.readUtf8String();
  } catch (error) {
    return '<unreadable>';
  }
}

const strcmpAddress = resolveGlobal('strcmp');
console.log('[trace_strcmp] strcmp @ ' + strcmpAddress);

Interceptor.attach(strcmpAddress, {
  onEnter(args) {
    const left = readCString(args[0]);
    const right = readCString(args[1]);
    console.log('FLAB strcmp a=' + JSON.stringify(left) + ' b=' + JSON.stringify(right));
  }
});
