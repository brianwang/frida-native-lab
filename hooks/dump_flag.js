'use strict';

/*
 * dump_flag.js -- decrypt and print the flag at runtime.
 *
 * Usage:
 *   frida -f ./target/build/vault -l hooks/dump_flag.js -q -t 2 -- wrong-license
 *
 * The flag blob is useless under `strings`, but the process contains the
 * XOR key and decrypt_flag(). Calling that function in-process gives us the
 * plaintext without patching anything.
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

const decryptFlagAddress = resolveGlobal('decrypt_flag');
console.log('[dump_flag] decrypt_flag @ ' + decryptFlagAddress);

const decryptFlag = new NativeFunction(decryptFlagAddress, 'void', ['pointer', 'ulong']);
const buffer = Memory.alloc(256);
decryptFlag(buffer, 256);

console.log('FLAB flag ' + buffer.readUtf8String());
