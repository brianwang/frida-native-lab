'use strict';

/*
 * bypass_license.js -- force the license check to succeed.
 *
 * Usage (authorized patch demo; pair with bypass_antidebug.js when spawning):
 *   frida -f ./target/build/vault \
 *     -l hooks/bypass_antidebug.js -l hooks/bypass_license.js \
 *     -q -t 2 -- wrong-license
 *
 * check_license() is exported because the target is linked with -rdynamic.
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

const checkLicenseAddress = resolveGlobal('check_license');
console.log('[bypass_license] check_license @ ' + checkLicenseAddress);

Interceptor.attach(checkLicenseAddress, {
  onEnter(args) {
    try {
      console.log('FLAB license_input ' + JSON.stringify(args[0].readUtf8String()));
    } catch (error) {
      console.log('FLAB license_input <unreadable>');
    }
  },
  onLeave(retval) {
    const original = retval.toInt32();
    retval.replace(1);
    console.log('FLAB license_patch original=' + original + ' forced=1');
  }
});
