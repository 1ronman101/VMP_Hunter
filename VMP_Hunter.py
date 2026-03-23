import frida
import sys
import os
import threading
import time

FRIDA_SCRIPT = r"""
'use strict';

const CONFIG = {
    maxStringLen: 256,
    bufferDumpMaxSize: 512,
    logTimestamps: true
};

const hookedModules = new Set();
const hookedFunctions = new Set();

function timestamp() {
    if (!CONFIG.logTimestamps) return '';
    const d = new Date();
    return `[${d.toTimeString().split(' ')[0]}.${d.getMilliseconds().toString().padStart(3,'0')}] `;
}

function dumpHex(ptrVal, size) {
    try {
        if (ptrVal.isNull() || size <= 0) return '<null>';
        const clampedSize = Math.min(size, CONFIG.bufferDumpMaxSize);
        return Array.from(new Uint8Array(ptrVal.readByteArray(clampedSize)))
            .map(b => ('0' + b.toString(16)).slice(-2)).join(' ');
    } catch (e) { return '<unreadable>'; }
}

function dumpAscii(ptrVal, size) {
    try {
        if (ptrVal.isNull() || size <= 0) return '';
        const clampedSize = Math.min(size, CONFIG.maxStringLen);
        const bytes = new Uint8Array(ptrVal.readByteArray(clampedSize));
        return Array.from(bytes).map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('');
    } catch (e) { return '<unreadable>'; }
}

function findExport(dllName, funcName) {
    try {
        const mod = Process.getModuleByName(dllName);
        return mod ? mod.getExportByName(funcName) : null;
    } catch (e) { return null; }
}

function safeAttach(dll, func, tag, callbacks) {
    const hookId = `${dll}!${func}`;
    if (hookedFunctions.has(hookId)) return false;
    
    const addr = findExport(dll, func);
    if (addr) {
        hookedFunctions.add(hookId);
        try {
            Interceptor.attach(addr, callbacks);
            console.log(`${timestamp()}[\x1b[32m+\x1b[0m] Hooked: ${hookId} @ ${addr}`);
            return true;
        } catch (e) {
            console.log(`${timestamp()}[\x1b[31m!\x1b[0m] Failed to hook ${hookId}: ${e}`);
        }
    }
    return false;
}

// ============================================================================
// 1. BCRYPT ENCRYPTION/DECRYPTION HOOKS (Modern Windows Crypto)
// ============================================================================
function hookBCrypt() {
    // BCryptEncrypt
    safeAttach('bcrypt.dll', 'BCryptEncrypt', '[BCRYPT]', {
        onEnter: function(args) {
            this.hKey = args[0];
            this.pbInput = args[1];
            this.cbInput = args[2].toInt32();
            this.pbOutput = args[5];
            this.pcbResult = args[7];
            
            console.log(`\n${timestamp()}[\x1b[35mBCRYPT-ENCRYPT\x1b[0m] BCryptEncrypt called`);
            console.log(`    [Input Size]: ${this.cbInput} bytes`);
            if (this.cbInput > 0 && !this.pbInput.isNull()) {
                console.log(`    [Plaintext Hex]: ${dumpHex(this.pbInput, this.cbInput)}`);
                console.log(`    [Plaintext ASCII]: ${dumpAscii(this.pbInput, this.cbInput)}`);
            }
        },
        onLeave: function(retval) {
            if (retval.toInt32() === 0 && !this.pcbResult.isNull()) {
                try {
                    const outSize = this.pcbResult.readU32();
                    if (outSize > 0 && !this.pbOutput.isNull()) {
                        console.log(`    [Ciphertext Size]: ${outSize} bytes`);
                        console.log(`    [Ciphertext Hex]: ${dumpHex(this.pbOutput, outSize)}`);
                    }
                } catch(e) {}
            }
        }
    });

    // BCryptDecrypt
    safeAttach('bcrypt.dll', 'BCryptDecrypt', '[BCRYPT]', {
        onEnter: function(args) {
            this.hKey = args[0];
            this.pbInput = args[1];
            this.cbInput = args[2].toInt32();
            this.pbOutput = args[5];
            this.pcbResult = args[7];
            
            console.log(`\n${timestamp()}[\x1b[35mBCRYPT-DECRYPT\x1b[0m] BCryptDecrypt called`);
            console.log(`    [Input Size]: ${this.cbInput} bytes`);
            if (this.cbInput > 0 && !this.pbInput.isNull()) {
                console.log(`    [Ciphertext Hex]: ${dumpHex(this.pbInput, this.cbInput)}`);
            }
        },
        onLeave: function(retval) {
            if (retval.toInt32() === 0 && !this.pcbResult.isNull()) {
                try {
                    const outSize = this.pcbResult.readU32();
                    if (outSize > 0 && !this.pbOutput.isNull()) {
                        console.log(`    [Decrypted Size]: ${outSize} bytes`);
                        console.log(`    [Decrypted Hex]: ${dumpHex(this.pbOutput, outSize)}`);
                        console.log(`    [Decrypted ASCII]: ${dumpAscii(this.pbOutput, outSize)}`);
                    }
                } catch(e) {}
            }
        }
    });

    // BCryptGenerateSymmetricKey - Capture key material
    safeAttach('bcrypt.dll', 'BCryptGenerateSymmetricKey', '[BCRYPT]', {
        onEnter: function(args) {
            this.pbSecret = args[3];
            this.cbSecret = args[4].toInt32();
            
            console.log(`\n${timestamp()}[\x1b[33mBCRYPT-KEYGEN\x1b[0m] BCryptGenerateSymmetricKey`);
            if (this.cbSecret > 0 && !this.pbSecret.isNull()) {
                console.log(`    [Key Material Size]: ${this.cbSecret} bytes`);
                console.log(`    [Key Material Hex]: ${dumpHex(this.pbSecret, this.cbSecret)}`);
            }
        }
    });

    // BCryptOpenAlgorithmProvider - Track algorithm usage
    safeAttach('bcrypt.dll', 'BCryptOpenAlgorithmProvider', '[BCRYPT]', {
        onEnter: function(args) {
            try {
                this.algId = args[1].readUtf16String();
            } catch(e) { this.algId = '<unknown>'; }
        },
        onLeave: function(retval) {
            if (retval.toInt32() === 0) {
                console.log(`${timestamp()}[\x1b[33mBCRYPT-ALG\x1b[0m] Algorithm opened: ${this.algId}`);
            }
        }
    });

    // BCryptHash - Hash operations
    safeAttach('bcrypt.dll', 'BCryptHash', '[BCRYPT]', {
        onEnter: function(args) {
            this.pbInput = args[2];
            this.cbInput = args[3].toInt32();
            this.pbOutput = args[4];
            this.cbOutput = args[5].toInt32();
        },
        onLeave: function(retval) {
            if (retval.toInt32() === 0) {
                console.log(`\n${timestamp()}[\x1b[33mBCRYPT-HASH\x1b[0m] BCryptHash`);
                console.log(`    [Input Size]: ${this.cbInput} bytes`);
                console.log(`    [Input Hex]: ${dumpHex(this.pbInput, this.cbInput)}`);
                console.log(`    [Hash Output]: ${dumpHex(this.pbOutput, this.cbOutput)}`);
            }
        }
    });
}

// ============================================================================
// 2. CRYPT32 / ADVAPI32 HOOKS (Legacy Crypto + DPAPI)
// ============================================================================
function hookLegacyCrypto() {
    // CryptUnprotectData (DPAPI Decryption)
    safeAttach('crypt32.dll', 'CryptUnprotectData', '[DPAPI]', {
        onEnter: function(args) {
            this.pDataIn = args[0];
            this.pDataOut = args[6];
            console.log(`\n${timestamp()}[\x1b[31mDPAPI-DECRYPT\x1b[0m] CryptUnprotectData called`);
            try {
                const cbData = this.pDataIn.readU32();
                const pbData = Process.pointerSize === 8 ? this.pDataIn.add(8).readPointer() : this.pDataIn.add(4).readPointer();
                console.log(`    [Encrypted Blob Size]: ${cbData} bytes`);
                console.log(`    [Encrypted Hex]: ${dumpHex(pbData, cbData)}`);
            } catch(e) {}
        },
        onLeave: function(retval) {
            if (retval.toInt32() !== 0 && !this.pDataOut.isNull()) {
                try {
                    const cbData = this.pDataOut.readU32();
                    const pbData = Process.pointerSize === 8 ? this.pDataOut.add(8).readPointer() : this.pDataOut.add(4).readPointer();
                    console.log(`    [\x1b[31mDECRYPTED DATA\x1b[0m] (${cbData} bytes):`);
                    console.log(`    [Hex]: ${dumpHex(pbData, cbData)}`);
                    console.log(`    [ASCII]: ${dumpAscii(pbData, cbData)}`);
                } catch(e) {}
            }
        }
    });

    // CryptProtectData (DPAPI Encryption)
    safeAttach('crypt32.dll', 'CryptProtectData', '[DPAPI]', {
        onEnter: function(args) {
            this.pDataIn = args[0];
            this.pDataOut = args[6];
            console.log(`\n${timestamp()}[\x1b[35mDPAPI-ENCRYPT\x1b[0m] CryptProtectData called`);
            try {
                const cbData = this.pDataIn.readU32();
                const pbData = Process.pointerSize === 8 ? this.pDataIn.add(8).readPointer() : this.pDataIn.add(4).readPointer();
                console.log(`    [Plaintext Size]: ${cbData} bytes`);
                console.log(`    [Plaintext Hex]: ${dumpHex(pbData, cbData)}`);
                console.log(`    [Plaintext ASCII]: ${dumpAscii(pbData, cbData)}`);
            } catch(e) {}
        }
    });

    // SystemFunction032 (RC4)
    ['advapi32.dll', 'cryptbase.dll'].forEach(dll => {
        safeAttach(dll, 'SystemFunction032', '[RC4]', {
            onEnter: function(args) {
                console.log(`\n${timestamp()}[\x1b[35mRC4\x1b[0m] SystemFunction032 (${dll})`);
                try {
                    const keyLen = args[1].readU32();
                    const keyBuf = Process.pointerSize === 8 ? args[1].add(8).readPointer() : args[1].add(4).readPointer();
                    console.log(`    [RC4 Key Size]: ${keyLen} bytes`);
                    console.log(`    [RC4 Key Hex]: ${dumpHex(keyBuf, keyLen)}`);
                    
                    const dataLen = args[0].readU32();
                    const dataBuf = Process.pointerSize === 8 ? args[0].add(8).readPointer() : args[0].add(4).readPointer();
                    this.dataLen = dataLen;
                    this.dataBuf = dataBuf;
                    console.log(`    [Data Size]: ${dataLen} bytes`);
                    console.log(`    [Data Before]: ${dumpHex(dataBuf, dataLen)}`);
                } catch(e) {}
            },
            onLeave: function(retval) {
                if (this.dataBuf && this.dataLen) {
                    console.log(`    [Data After]: ${dumpHex(this.dataBuf, this.dataLen)}`);
                    console.log(`    [ASCII]: ${dumpAscii(this.dataBuf, this.dataLen)}`);
                }
            }
        });
    });

    // CryptEncrypt / CryptDecrypt (CryptoAPI)
    safeAttach('advapi32.dll', 'CryptEncrypt', '[CRYPTAPI]', {
        onEnter: function(args) {
            this.pbData = args[4];
            this.pdwDataLen = args[5];
            this.inputLen = this.pdwDataLen.readU32();
            console.log(`\n${timestamp()}[\x1b[35mCRYPT-ENCRYPT\x1b[0m] CryptEncrypt`);
            console.log(`    [Input Size]: ${this.inputLen} bytes`);
            console.log(`    [Plaintext Hex]: ${dumpHex(this.pbData, this.inputLen)}`);
        },
        onLeave: function(retval) {
            if (retval.toInt32() !== 0) {
                const outLen = this.pdwDataLen.readU32();
                console.log(`    [Ciphertext Size]: ${outLen} bytes`);
                console.log(`    [Ciphertext Hex]: ${dumpHex(this.pbData, outLen)}`);
            }
        }
    });

    safeAttach('advapi32.dll', 'CryptDecrypt', '[CRYPTAPI]', {
        onEnter: function(args) {
            this.pbData = args[4];
            this.pdwDataLen = args[5];
            this.inputLen = this.pdwDataLen.readU32();
            console.log(`\n${timestamp()}[\x1b[35mCRYPT-DECRYPT\x1b[0m] CryptDecrypt`);
            console.log(`    [Ciphertext Size]: ${this.inputLen} bytes`);
            console.log(`    [Ciphertext Hex]: ${dumpHex(this.pbData, this.inputLen)}`);
        },
        onLeave: function(retval) {
            if (retval.toInt32() !== 0) {
                const outLen = this.pdwDataLen.readU32();
                console.log(`    [Decrypted Size]: ${outLen} bytes`);
                console.log(`    [Decrypted Hex]: ${dumpHex(this.pbData, outLen)}`);
                console.log(`    [Decrypted ASCII]: ${dumpAscii(this.pbData, outLen)}`);
            }
        }
    });
}

// ============================================================================
// 3. COMPREHENSIVE NETWORK API HOOKS
// ============================================================================
function hookNetworking() {
    // WS2_32 - send
    safeAttach('ws2_32.dll', 'send', '[NET]', {
        onEnter: function(args) {
            this.socket = args[0];
            this.buf = args[1];
            this.len = args[2].toInt32();
            console.log(`\n${timestamp()}[\x1b[36mNET-SEND\x1b[0m] send() | Socket: ${this.socket} | ${this.len} bytes`);
            console.log(`    [Data Hex]: ${dumpHex(this.buf, this.len)}`);
            console.log(`    [Data ASCII]: ${dumpAscii(this.buf, this.len)}`);
            printBacktrace(this.context);
        }
    });

    // WS2_32 - recv
    safeAttach('ws2_32.dll', 'recv', '[NET]', {
        onEnter: function(args) {
            this.socket = args[0];
            this.buf = args[1];
            this.len = args[2].toInt32();
        },
        onLeave: function(retval) {
            const received = retval.toInt32();
            if (received > 0) {
                console.log(`\n${timestamp()}[\x1b[36mNET-RECV\x1b[0m] recv() | Socket: ${this.socket} | ${received} bytes`);
                console.log(`    [Data Hex]: ${dumpHex(this.buf, received)}`);
                console.log(`    [Data ASCII]: ${dumpAscii(this.buf, received)}`);
            }
        }
    });

    // WS2_32 - WSASend
    safeAttach('ws2_32.dll', 'WSASend', '[NET]', {
        onEnter: function(args) {
            this.socket = args[0];
            const lpBuffers = args[1];
            try {
                const len = lpBuffers.add(Process.pointerSize === 8 ? 0 : 0).readU32();
                const buf = lpBuffers.add(Process.pointerSize === 8 ? 8 : 4).readPointer();
                console.log(`\n${timestamp()}[\x1b[36mNET-WSASEND\x1b[0m] WSASend() | Socket: ${this.socket} | ${len} bytes`);
                console.log(`    [Data Hex]: ${dumpHex(buf, len)}`);
                console.log(`    [Data ASCII]: ${dumpAscii(buf, len)}`);
                printBacktrace(this.context);
            } catch(e) {}
        }
    });

    // WS2_32 - WSARecv
    safeAttach('ws2_32.dll', 'WSARecv', '[NET]', {
        onEnter: function(args) {
            this.socket = args[0];
            this.lpBuffers = args[1];
            this.lpNumberOfBytesRecvd = args[3];
        },
        onLeave: function(retval) {
            if (retval.toInt32() === 0 && !this.lpNumberOfBytesRecvd.isNull()) {
                try {
                    const received = this.lpNumberOfBytesRecvd.readU32();
                    if (received > 0) {
                        const buf = this.lpBuffers.add(Process.pointerSize === 8 ? 8 : 4).readPointer();
                        console.log(`\n${timestamp()}[\x1b[36mNET-WSARECV\x1b[0m] WSARecv() | Socket: ${this.socket} | ${received} bytes`);
                        console.log(`    [Data Hex]: ${dumpHex(buf, received)}`);
                        console.log(`    [Data ASCII]: ${dumpAscii(buf, received)}`);
                    }
                } catch(e) {}
            }
        }
    });

    // WS2_32 - connect
    safeAttach('ws2_32.dll', 'connect', '[NET]', {
        onEnter: function(args) {
            this.socket = args[0];
            const sockaddr = args[1];
            try {
                const family = sockaddr.readU16();
                if (family === 2) { // AF_INET
                    const port = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
                    const ip = `${sockaddr.add(4).readU8()}.${sockaddr.add(5).readU8()}.${sockaddr.add(6).readU8()}.${sockaddr.add(7).readU8()}`;
                    this.target = `${ip}:${port}`;
                } else {
                    this.target = `family=${family}`;
                }
            } catch(e) { this.target = '<unknown>'; }
        },
        onLeave: function(retval) {
            const success = retval.toInt32() === 0 ? 'SUCCESS' : 'FAILED';
            console.log(`\n${timestamp()}[\x1b[36mNET-CONNECT\x1b[0m] connect() -> ${this.target} [${success}]`);
            printBacktrace(this.context);
        }
    });

    // WS2_32 - socket
    safeAttach('ws2_32.dll', 'socket', '[NET]', {
        onEnter: function(args) {
            this.af = args[0].toInt32();
            this.type = args[1].toInt32();
            this.protocol = args[2].toInt32();
        },
        onLeave: function(retval) {
            const afName = this.af === 2 ? 'AF_INET' : this.af === 23 ? 'AF_INET6' : `AF_${this.af}`;
            const typeName = this.type === 1 ? 'SOCK_STREAM' : this.type === 2 ? 'SOCK_DGRAM' : `TYPE_${this.type}`;
            console.log(`${timestamp()}[\x1b[36mNET-SOCKET\x1b[0m] socket(${afName}, ${typeName}) = ${retval}`);
        }
    });

    // DNS Resolution - getaddrinfo
    safeAttach('ws2_32.dll', 'getaddrinfo', '[DNS]', {
        onEnter: function(args) {
            try {
                this.hostname = args[0].readCString();
                this.service = args[1].isNull() ? null : args[1].readCString();
            } catch(e) { this.hostname = '<unknown>'; }
        },
        onLeave: function(retval) {
            if (retval.toInt32() === 0) {
                console.log(`${timestamp()}[\x1b[33mDNS\x1b[0m] getaddrinfo("${this.hostname}", "${this.service || ''}")`);
            }
        }
    });

    // DNS Resolution - gethostbyname
    safeAttach('ws2_32.dll', 'gethostbyname', '[DNS]', {
        onEnter: function(args) {
            try { this.name = args[0].readCString(); } catch(e) { this.name = '<unknown>'; }
        },
        onLeave: function(retval) {
            if (!retval.isNull()) {
                console.log(`${timestamp()}[\x1b[33mDNS\x1b[0m] gethostbyname("${this.name}")`);
                try {
                    const h_addr_list = retval.add(Process.pointerSize === 8 ? 24 : 12).readPointer();
                    if (!h_addr_list.isNull()) {
                        const addr = h_addr_list.readPointer();
                        if (!addr.isNull()) {
                            const ip = `${addr.readU8()}.${addr.add(1).readU8()}.${addr.add(2).readU8()}.${addr.add(3).readU8()}`;
                            console.log(`    [Resolved IP]: ${ip}`);
                        }
                    }
                } catch(e) {}
            }
        }
    });

    // DNSAPI - DnsQuery
    safeAttach('dnsapi.dll', 'DnsQuery_A', '[DNS]', {
        onEnter: function(args) {
            try { this.name = args[0].readCString(); } catch(e) { this.name = '<unknown>'; }
            this.type = args[1].toInt32();
        },
        onLeave: function(retval) {
            const typeName = this.type === 1 ? 'A' : this.type === 28 ? 'AAAA' : this.type === 5 ? 'CNAME' : `TYPE_${this.type}`;
            console.log(`${timestamp()}[\x1b[33mDNS\x1b[0m] DnsQuery_A("${this.name}", ${typeName})`);
        }
    });

    // NtDeviceIoControlFile - Low level network I/O
    safeAttach('ntdll.dll', 'NtDeviceIoControlFile', '[SYSCALL]', {
        onEnter: function(args) {
            this.ioControlCode = args[5].toInt32();
            this.inputBuffer = args[6];
            this.inputBufferLength = args[7].toInt32();
            
            // AFD_SEND (0x1201F), AFD_RECV (0x12017), AFD_CONNECT (0x12007)
            const afdCodes = { 0x1201F: 'AFD_SEND', 0x12017: 'AFD_RECV', 0x12007: 'AFD_CONNECT' };
            if (afdCodes[this.ioControlCode]) {
                if (!this.inputBuffer.isNull() && this.inputBufferLength > 0) {
                    console.log(`\n${timestamp()}[\x1b[36mSYSCALL\x1b[0m] NtDeviceIoControlFile (${afdCodes[this.ioControlCode]}) | ${this.inputBufferLength} bytes`);
                    console.log(`    [Data Hex]: ${dumpHex(this.inputBuffer, Math.min(this.inputBufferLength, 128))}`);
                    printBacktrace(this.context);
                }
            }
        }
    });

    // InternetOpen, InternetConnect, HttpOpenRequest, HttpSendRequest (if WinINet is loaded)
    ['wininet.dll', 'winhttp.dll'].forEach(dll => {
        safeAttach(dll, 'InternetConnectW', '[HTTP]', {
            onEnter: function(args) {
                try {
                    this.server = args[1].readUtf16String();
                    this.port = args[2].toInt32();
                } catch(e) {}
            },
            onLeave: function(retval) {
                console.log(`${timestamp()}[\x1b[36mHTTP\x1b[0m] InternetConnectW -> ${this.server}:${this.port}`);
            }
        });
    });
}

// ============================================================================
// 4. UTILITY FUNCTIONS
// ============================================================================
function printBacktrace(ctx) {
    try {
        console.log(`    [\x1b[33mSTACK TRACE\x1b[0m]:`);
        const backtrace = Thread.backtrace(ctx, Backtracer.ACCURATE).map(DebugSymbol.fromAddress);
        backtrace.slice(0, 10).forEach(sym => {
            if (!sym.moduleName) {
                console.log(`      => [\x1b[31mSHELLCODE\x1b[0m] ${sym.address}`);
            } else {
                console.log(`      -> ${sym.name || sym.address} (${sym.moduleName})`);
            }
        });
    } catch(e) {}
}

// ============================================================================
// 5. DYNAMIC DLL LOADING HOOK
// ============================================================================
function hookDllLoader() {
    safeAttach('ntdll.dll', 'LdrLoadDll', '[LOADER]', {
        onEnter: function(args) {
            if (!args[2].isNull()) {
                try {
                    const bufPtr = Process.pointerSize === 8 ? args[2].add(8).readPointer() : args[2].add(4).readPointer();
                    this.dllName = bufPtr.readUtf16String(args[2].readU16() / 2);
                } catch(e) {}
            }
        },
        onLeave: function(retval) {
            if (retval.toInt32() === 0 && this.dllName) {
                const nameLower = this.dllName.toLowerCase();
                if (!hookedModules.has(nameLower)) {
                    hookedModules.add(nameLower);
                    console.log(`${timestamp()}[\x1b[33mMOD\x1b[0m] Loaded: ${this.dllName}`);
                    applyAllHooks();
                }
            }
        }
    });
}

// ============================================================================
// 6. ANTI-DEBUG BYPASS
// ============================================================================
function bypassAntiDebug() {
    safeAttach('kernel32.dll', 'IsDebuggerPresent', '[ANTI-DBG]', {
        onLeave: function(retval) { retval.replace(ptr(0)); }
    });
    
    safeAttach('ntdll.dll', 'NtQueryInformationProcess', '[ANTI-DBG]', {
        onEnter: function(args) {
            this.infoClass = args[1].toInt32();
            this.buffer = args[2];
        },
        onLeave: function(retval) {
            // ProcessDebugPort = 7, ProcessDebugObjectHandle = 30, ProcessDebugFlags = 31
            if ([7, 30, 31].includes(this.infoClass)) {
                try { this.buffer.writeU32(0); } catch(e) {}
            }
        }
    });
}

// ============================================================================
// 7. MAIN INITIALIZATION
// ============================================================================
function applyAllHooks() {
    hookBCrypt();
    hookLegacyCrypto();
    hookNetworking();
}

console.log('='.repeat(60));
console.log('  FRIDA INSTRUMENTATION ENGINE - Enhanced Edition');
console.log('  Tracking: Encryption, Decryption, Network APIs');
console.log('='.repeat(60));

hookDllLoader();
bypassAntiDebug();
applyAllHooks();

console.log(`${timestamp()}[+] Instrumentation Active. Monitoring execution...`);
"""

class RobustHunter:
    def __init__(self, target_exe):
        self.target_exe = target_exe
        self.device = frida.get_local_device()
        self.stop_event = threading.Event()
        self.sessions = []
        self.lock = threading.Lock()

    def on_message(self, message, data):
        if message['type'] == 'error':
            print(f"\n[\033[91mFrida Error\033[0m]: {message.get('description')}")
            if 'lineNumber' in message:
                print(f"    Line: {message.get('lineNumber')}, Column: {message.get('columnNumber')}")
            if 'stack' in message:
                print(f"    Stack: {message.get('stack')[:200]}")
        elif message['type'] == 'send':
            payload = message.get('payload')
            if payload:
                print(f"[Payload] {payload}")

    def on_detached(self, reason):
        print(f"\n[*] Process detached. Reason: {reason}")
        self.stop_event.set()

    def on_child_added(self, child):
        print(f"[*] Child process spawned: PID={child.pid}")
        try:
            session = self.device.attach(child.pid)
            with self.lock:
                self.sessions.append(session)
            script = session.create_script(FRIDA_SCRIPT)
            script.on('message', self.on_message)
            script.load()
            self.device.resume(child.pid)
        except Exception as e:
            print(f"[!] Failed to attach to child {child.pid}: {e}")

    def cleanup(self):
        with self.lock:
            for session in self.sessions:
                try:
                    session.detach()
                except:
                    pass
            self.sessions.clear()

    def run(self):
        self.device.on("child-added", self.on_child_added)
        print(f"[*] Spawning {self.target_exe}...")
        print(f"[*] Working directory: {os.getcwd()}")
        
        try:
            pid = self.device.spawn([self.target_exe], stdio='pipe')
            print(f"[*] Process spawned with PID: {pid}")
            
            session = self.device.attach(pid)
            session.enable_child_gating()
            session.on('detached', self.on_detached)
            
            with self.lock:
                self.sessions.append(session)
            
            script = session.create_script(FRIDA_SCRIPT)
            script.on('message', self.on_message)
            script.load()
            
            print(f"[*] Resuming process execution...")
            self.device.resume(pid)
            
            try:
                self.stop_event.wait()
            except KeyboardInterrupt:
                print("\n[*] Interrupted by user. Cleaning up...")
                
        except frida.ProcessNotFoundError:
            print(f"[!] Process not found: {self.target_exe}")
        except frida.PermissionDeniedError:
            print(f"[!] Permission denied. Try running as Administrator.")
        except Exception as e:
            print(f"[!] Failed: {type(e).__name__}: {e}")
        finally:
            self.cleanup()

if __name__ == '__main__':
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        target = "YourFile.exe"
    
    if not os.path.exists(target):
        print(f"[!] Could not find {target}")
        print(f"    Current directory: {os.getcwd()}")
        sys.exit(1)
    
    print(f"[*] Target: {os.path.abspath(target)}")
    hunter = RobustHunter(target)
    hunter.run()
