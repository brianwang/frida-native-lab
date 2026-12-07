'use strict';

/*
 * bypass_antidebug.js -- make check_debugger() always report "no tracer".
 *
 * Usage:
 *   frida -f ./target/build/vault -l hooks/bypass_antidebug.js -q -t 2 -- wrong-license
 *
 * check_debugger() reads TracerPid and calls ptrace(PTRACE_TRACEME). Frida 17
 * detaches its startup tracer before the target's main runs, so on Linux the
 * un-hooked target usually sees no tracer; this hook still forces the result
 * to 0 whenever the check does fire (for example under a real tracer that
 * Frida tolerates), and it keeps the scenario output explicit.
 * See README.md, "Anti-debug, honestly".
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

const checkDebuggerAddress = resolveGlobal('check_debugger');
console.log('[bypass_antidebug] check_debugger @ ' + checkDebuggerAddress);

Interceptor.attach(checkDebuggerAddress, {
  onLeave(retval) {
    const original = retval.toInt32();
    retval.replace(0);
    console.log('FLAB antidebug_patch original=' + original + ' forced=0');
  }
});
