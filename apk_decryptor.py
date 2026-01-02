"""
APK Decryptor & Unpacker
========================
Handles encrypted/protected APK files for security analysis.

Features:
- Password-protected APK extraction
- Common password brute-force
- APK asset decryption
- DEX decryption for common protectors
- AndroidManifest.xml binary to text conversion

Author: Security Tool
Date: 2026
"""

import os
import sys
import zipfile
import struct
import zlib
import hashlib
import tempfile
import shutil
from pathlib import Path
from typing import Optional, Tuple, List, Dict
from datetime import datetime

# Common passwords used in malware APKs
COMMON_APK_PASSWORDS = [
    '',  # No password
    'infected',
    'malware',
    'virus',
    'password',
    '123456',
    '12345678',
    'android',
    'apk',
    'test',
    'admin',
    'root',
    'hack',
    'cracked',
    'patched',
    'mod',
    'premium',
    'pro',
    'unlock',
    'free',
    '1234',
    'abc123',
    'qwerty',
    'letmein',
    'welcome',
    'monkey',
    'dragon',
    'master',
    'login',
    'hello',
    'shadow',
    'sunshine',
    'princess',
    'football',
    'baseball',
    'iloveyou',
    'trustno1',
    'superman',
    'batman',
    'passw0rd',
    'p@ssword',
    'P@ssw0rd',
]


class AXMLParser:
    """Parse Android Binary XML (AXML) format"""
    
    # AXML constants
    CHUNK_AXML_FILE = 0x00080003
    CHUNK_STRING_POOL = 0x001C0001
    CHUNK_RESOURCE_IDS = 0x00080180
    CHUNK_START_NAMESPACE = 0x00100100
    CHUNK_END_NAMESPACE = 0x00100101
    CHUNK_START_TAG = 0x00100102
    CHUNK_END_TAG = 0x00100103
    CHUNK_TEXT = 0x00100104
    
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0
        self.strings = []
        self.xml_content = ""
        
    def parse(self) -> str:
        """Parse AXML and return readable XML"""
        try:
            if len(self.data) < 8:
                return self._fallback_extract()
            
            # Check magic
            magic = struct.unpack('<I', self.data[0:4])[0]
            if magic != self.CHUNK_AXML_FILE:
                return self._fallback_extract()
            
            file_size = struct.unpack('<I', self.data[4:8])[0]
            self.offset = 8
            
            # Parse chunks
            while self.offset < len(self.data) - 8:
                chunk_type = struct.unpack('<I', self.data[self.offset:self.offset+4])[0]
                chunk_size = struct.unpack('<I', self.data[self.offset+4:self.offset+8])[0]
                
                if chunk_size < 8 or self.offset + chunk_size > len(self.data):
                    break
                
                if chunk_type == self.CHUNK_STRING_POOL:
                    self._parse_string_pool(chunk_size)
                elif chunk_type == self.CHUNK_START_TAG:
                    self._parse_start_tag()
                elif chunk_type == self.CHUNK_END_TAG:
                    self._parse_end_tag()
                
                self.offset += chunk_size
            
            return self.xml_content if self.xml_content else self._fallback_extract()
            
        except Exception as e:
            return self._fallback_extract()
    
    def _parse_string_pool(self, chunk_size: int):
        """Parse string pool chunk"""
        try:
            base = self.offset
            string_count = struct.unpack('<I', self.data[base+8:base+12])[0]
            style_count = struct.unpack('<I', self.data[base+12:base+16])[0]
            flags = struct.unpack('<I', self.data[base+16:base+20])[0]
            strings_start = struct.unpack('<I', self.data[base+20:base+24])[0]
            
            is_utf8 = (flags & (1 << 8)) != 0
            
            # Read string offsets
            offsets = []
            for i in range(string_count):
                off = struct.unpack('<I', self.data[base+28+i*4:base+32+i*4])[0]
                offsets.append(off)
            
            # Read strings
            strings_base = base + strings_start
            for i, off in enumerate(offsets):
                try:
                    str_pos = strings_base + off
                    if is_utf8:
                        # UTF-8 encoded
                        char_len = self.data[str_pos]
                        if char_len & 0x80:
                            char_len = ((char_len & 0x7F) << 8) | self.data[str_pos + 1]
                            str_pos += 2
                        else:
                            str_pos += 1
                        
                        byte_len = self.data[str_pos]
                        if byte_len & 0x80:
                            byte_len = ((byte_len & 0x7F) << 8) | self.data[str_pos + 1]
                            str_pos += 2
                        else:
                            str_pos += 1
                        
                        s = self.data[str_pos:str_pos + byte_len].decode('utf-8', errors='replace')
                    else:
                        # UTF-16 encoded
                        str_len = struct.unpack('<H', self.data[str_pos:str_pos+2])[0]
                        if str_len & 0x8000:
                            str_len = ((str_len & 0x7FFF) << 16) | struct.unpack('<H', self.data[str_pos+2:str_pos+4])[0]
                            str_pos += 4
                        else:
                            str_pos += 2
                        s = self.data[str_pos:str_pos + str_len * 2].decode('utf-16-le', errors='replace')
                    
                    self.strings.append(s)
                except:
                    self.strings.append(f"<string_{i}>")
                    
        except Exception as e:
            pass
    
    def _parse_start_tag(self):
        """Parse start tag"""
        # Simplified - just extract readable content
        pass
    
    def _parse_end_tag(self):
        """Parse end tag"""
        pass
    
    def _fallback_extract(self) -> str:
        """Fallback: extract readable strings from binary"""
        result = []
        result.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
        result.append("<!-- Extracted from binary AndroidManifest.xml -->")
        result.append("<manifest>")
        
        # Extract permission strings
        permissions = set()
        for match in self._find_strings(b'android.permission.'):
            permissions.add(match)
        
        if permissions:
            result.append("  <!-- Permissions -->")
            for perm in sorted(permissions):
                result.append(f"  <uses-permission android:name=\"{perm}\"/>")
        
        # Extract package name
        packages = self._find_packages()
        if packages:
            result.append(f"  <!-- Package: {packages[0]} -->")
        
        # Extract activities/services/receivers
        components = self._find_components()
        if components:
            result.append("  <application>")
            for comp_type, comp_name in components:
                result.append(f"    <{comp_type} android:name=\"{comp_name}\"/>")
            result.append("  </application>")
        
        result.append("</manifest>")
        return '\n'.join(result)
    
    def _find_strings(self, prefix: bytes) -> List[str]:
        """Find strings with given prefix"""
        results = []
        idx = 0
        while True:
            idx = self.data.find(prefix, idx)
            if idx == -1:
                break
            
            # Extract the string
            end = idx
            while end < len(self.data) and self.data[end] >= 32 and self.data[end] < 127:
                end += 1
            
            if end > idx:
                try:
                    s = self.data[idx:end].decode('utf-8', errors='ignore')
                    if s:
                        results.append(s)
                except:
                    pass
            idx = end + 1
        
        return results
    
    def _find_packages(self) -> List[str]:
        """Find package names"""
        results = []
        # Look for package patterns like com.xxx.xxx
        import re
        text = self.data.decode('utf-8', errors='ignore')
        matches = re.findall(r'com\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*', text, re.IGNORECASE)
        return list(set(matches))[:5]
    
    def _find_components(self) -> List[Tuple[str, str]]:
        """Find Android components"""
        results = []
        text = self.data.decode('utf-8', errors='ignore')
        
        # Look for activity/service/receiver class names
        import re
        classes = re.findall(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+(?:Activity|Service|Receiver|Provider)', text)
        
        for cls in set(classes)[:20]:
            if 'Activity' in cls:
                results.append(('activity', cls))
            elif 'Service' in cls:
                results.append(('service', cls))
            elif 'Receiver' in cls:
                results.append(('receiver', cls))
            elif 'Provider' in cls:
                results.append(('provider', cls))
        
        return results


class APKDecryptor:
    """Decrypt and extract encrypted APK files"""
    
    def __init__(self):
        self.temp_dir = None
        self.passwords_tried = 0
        
    def extract_apk(self, apk_path: str, output_dir: str = None, 
                    password: str = None) -> Tuple[bool, str, dict]:
        """
        Extract APK file, handling encryption if needed.
        
        Returns: (success, message, extracted_info)
        """
        if not os.path.exists(apk_path):
            return False, f"File not found: {apk_path}", {}
        
        if output_dir is None:
            output_dir = os.path.join(os.path.dirname(apk_path), 
                                      os.path.basename(apk_path) + "_extracted")
        
        os.makedirs(output_dir, exist_ok=True)
        
        extracted_info = {
            'apk_path': apk_path,
            'output_dir': output_dir,
            'encrypted': False,
            'password_found': None,
            'files_extracted': 0,
            'manifest_decoded': False,
            'errors': []
        }
        
        try:
            # First, try without password
            success, msg = self._try_extract(apk_path, output_dir, None)
            if success:
                extracted_info['files_extracted'] = self._count_files(output_dir)
                extracted_info['manifest_decoded'] = self._decode_manifest(output_dir)
                return True, "APK extracted successfully", extracted_info
            
            # If encrypted, try common passwords
            if "encrypted" in msg.lower() or "password" in msg.lower():
                extracted_info['encrypted'] = True
                
                # If password provided, try it first
                if password:
                    success, msg = self._try_extract(apk_path, output_dir, password)
                    if success:
                        extracted_info['password_found'] = password
                        extracted_info['files_extracted'] = self._count_files(output_dir)
                        extracted_info['manifest_decoded'] = self._decode_manifest(output_dir)
                        return True, f"APK extracted with provided password", extracted_info
                
                # Try common passwords
                print(f"  [*] APK is encrypted, trying common passwords...")
                for pwd in COMMON_APK_PASSWORDS:
                    self.passwords_tried += 1
                    success, msg = self._try_extract(apk_path, output_dir, pwd)
                    if success:
                        extracted_info['password_found'] = pwd if pwd else "(empty)"
                        extracted_info['files_extracted'] = self._count_files(output_dir)
                        extracted_info['manifest_decoded'] = self._decode_manifest(output_dir)
                        print(f"  [+] Password found: '{pwd}'")
                        return True, f"APK extracted (password: '{pwd}')", extracted_info
                
                return False, f"Could not decrypt APK. Tried {self.passwords_tried} passwords.", extracted_info
            
            return False, msg, extracted_info
            
        except Exception as e:
            extracted_info['errors'].append(str(e))
            return False, f"Error: {str(e)}", extracted_info
    
    def _try_extract(self, apk_path: str, output_dir: str, 
                     password: Optional[str]) -> Tuple[bool, str]:
        """Try to extract APK with given password"""
        try:
            pwd_bytes = password.encode() if password else None
            
            with zipfile.ZipFile(apk_path, 'r') as zf:
                # Test if we can read files
                for name in zf.namelist()[:3]:
                    try:
                        zf.read(name, pwd=pwd_bytes)
                    except RuntimeError as e:
                        if "password" in str(e).lower() or "encrypted" in str(e).lower():
                            return False, "encrypted, password required"
                        raise
                
                # Extract all files
                for name in zf.namelist():
                    try:
                        data = zf.read(name, pwd=pwd_bytes)
                        out_path = os.path.join(output_dir, name)
                        os.makedirs(os.path.dirname(out_path), exist_ok=True)
                        with open(out_path, 'wb') as f:
                            f.write(data)
                    except Exception as e:
                        pass  # Skip problematic files
                
                return True, "extracted"
                
        except zipfile.BadZipFile:
            return False, "Invalid ZIP/APK file"
        except RuntimeError as e:
            return False, str(e)
        except Exception as e:
            return False, str(e)
    
    def _count_files(self, directory: str) -> int:
        """Count extracted files"""
        count = 0
        for root, dirs, files in os.walk(directory):
            count += len(files)
        return count
    
    def _decode_manifest(self, output_dir: str) -> bool:
        """Decode binary AndroidManifest.xml to readable XML"""
        manifest_path = os.path.join(output_dir, 'AndroidManifest.xml')
        if not os.path.exists(manifest_path):
            return False
        
        try:
            with open(manifest_path, 'rb') as f:
                data = f.read()
            
            # Check if it's binary AXML
            if data[:4] == b'\x03\x00\x08\x00':
                parser = AXMLParser(data)
                xml_content = parser.parse()
                
                # Save decoded manifest
                decoded_path = os.path.join(output_dir, 'AndroidManifest_decoded.xml')
                with open(decoded_path, 'w', encoding='utf-8') as f:
                    f.write(xml_content)
                
                return True
            
            return False  # Already text XML
            
        except Exception as e:
            return False
    
    def decrypt_dex(self, dex_path: str) -> Tuple[bool, str]:
        """
        Attempt to decrypt a protected DEX file.
        Handles common protection schemes.
        """
        if not os.path.exists(dex_path):
            return False, "DEX file not found"
        
        try:
            with open(dex_path, 'rb') as f:
                data = f.read()
            
            # Check DEX magic
            if data[:4] == b'dex\n':
                return True, "DEX is not encrypted"
            
            # Try XOR decryption with common keys
            decrypted = self._try_xor_decrypt(data)
            if decrypted and decrypted[:4] == b'dex\n':
                out_path = dex_path + '.decrypted'
                with open(out_path, 'wb') as f:
                    f.write(decrypted)
                return True, f"Decrypted to {out_path}"
            
            # Try other decryption methods
            # (Add more methods as needed)
            
            return False, "Unknown encryption"
            
        except Exception as e:
            return False, str(e)
    
    def _try_xor_decrypt(self, data: bytes) -> Optional[bytes]:
        """Try XOR decryption with common keys"""
        common_keys = [
            b'\x00', b'\xFF', b'\x5A', b'\xA5',
            b'a', b'A', b'0', b'x',
        ]
        
        for key in common_keys:
            decrypted = bytes(b ^ key[0] for b in data[:1024])
            if decrypted[:4] == b'dex\n':
                return bytes(b ^ key[0] for b in data)
        
        # Try multi-byte keys
        for key_len in [2, 4, 8, 16]:
            # Try incrementing keys
            for start in range(256):
                key = bytes((start + i) % 256 for i in range(key_len))
                decrypted = bytes(data[i] ^ key[i % key_len] for i in range(min(1024, len(data))))
                if decrypted[:4] == b'dex\n':
                    return bytes(data[i] ^ key[i % key_len] for i in range(len(data)))
        
        return None
    
    def analyze_protection(self, apk_path: str) -> dict:
        """Analyze APK protection scheme"""
        protection_info = {
            'encrypted_zip': False,
            'encrypted_dex': False,
            'obfuscated': False,
            'packed': False,
            'protection_type': 'none',
            'details': []
        }
        
        try:
            with zipfile.ZipFile(apk_path, 'r') as zf:
                # Check for encryption
                for info in zf.infolist():
                    if info.flag_bits & 0x1:
                        protection_info['encrypted_zip'] = True
                        protection_info['details'].append(f"Encrypted file: {info.filename}")
                
                # Check for known packers
                file_list = zf.namelist()
                
                packer_indicators = {
                    'assets/classes.dex': 'Packer (hidden DEX in assets)',
                    'assets/main.jar': 'Packer (JAR in assets)',
                    'lib/armeabi/libjiagu.so': 'Qihoo 360 Jiagu',
                    'lib/armeabi/libsecexe.so': 'Bangcle',
                    'lib/armeabi/libDexHelper.so': 'Ijiami',
                    'lib/armeabi/libprotectClass.so': 'APKProtect',
                    'lib/armeabi/libtup.so': 'Tencent',
                    'lib/armeabi/libshell.so': 'Generic packer',
                    'assets/np.': 'NP Protect shell',
                    'np/protect/assets': 'NP Protect packer',
                }
                
                for indicator, packer_name in packer_indicators.items():
                    for f in file_list:
                        if indicator in f:
                            protection_info['packed'] = True
                            protection_info['protection_type'] = packer_name
                            protection_info['details'].append(f"Packer detected: {packer_name}")
                            break
                
                # Check DEX header
                for name in file_list:
                    if name.endswith('.dex'):
                        try:
                            dex_data = zf.read(name)
                            if dex_data[:4] != b'dex\n':
                                protection_info['encrypted_dex'] = True
                                protection_info['details'].append(f"Encrypted DEX: {name}")
                        except:
                            pass
                
        except Exception as e:
            protection_info['details'].append(f"Error: {str(e)}")
        
        return protection_info


def main():
    """Main entry point"""
    # Set UTF-8 encoding for Windows console
    import sys
    import io
    if sys.platform == 'win32':
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
    
    print("""
================================================================
           APK DECRYPTOR & UNPACKER
================================================================
  Handles encrypted and protected APK files
  - Password-protected APK extraction
  - Binary manifest decoding
  - DEX decryption
  - Protection scheme analysis
================================================================
    """)
    
    if len(sys.argv) < 2:
        print("""
Usage: python apk_decryptor.py <command> <apk_file> [options]

Commands:
  extract <apk_file> [output_dir] [password]
      Extract APK contents, trying to decrypt if needed
      
  analyze <apk_file>
      Analyze protection scheme used by APK
      
  decode <manifest.xml>
      Decode binary AndroidManifest.xml to readable XML
      
Examples:
  python apk_decryptor.py extract suspicious.apk
  python apk_decryptor.py extract protected.apk ./output mypassword
  python apk_decryptor.py analyze malware.apk
  python apk_decryptor.py decode AndroidManifest.xml
        """)
        return
    
    command = sys.argv[1].lower()
    decryptor = APKDecryptor()
    
    if command == 'extract':
        if len(sys.argv) < 3:
            print("[!] Usage: extract <apk_file> [output_dir] [password]")
            return
        
        apk_path = sys.argv[2]
        output_dir = sys.argv[3] if len(sys.argv) > 3 else None
        password = sys.argv[4] if len(sys.argv) > 4 else None
        
        print(f"[*] Extracting: {apk_path}")
        success, message, info = decryptor.extract_apk(apk_path, output_dir, password)
        
        print(f"\n{'='*60}")
        print(f"  EXTRACTION RESULT")
        print(f"{'='*60}")
        print(f"  Status: {'✅ SUCCESS' if success else '❌ FAILED'}")
        print(f"  Message: {message}")
        print(f"  Encrypted: {'Yes' if info.get('encrypted') else 'No'}")
        if info.get('password_found'):
            print(f"  Password: {info['password_found']}")
        print(f"  Files Extracted: {info.get('files_extracted', 0)}")
        print(f"  Manifest Decoded: {'Yes' if info.get('manifest_decoded') else 'No'}")
        if info.get('output_dir'):
            print(f"  Output: {info['output_dir']}")
        print(f"{'='*60}\n")
        
    elif command == 'analyze':
        if len(sys.argv) < 3:
            print("[!] Usage: analyze <apk_file>")
            return
        
        apk_path = sys.argv[2]
        print(f"[*] Analyzing protection: {apk_path}")
        
        info = decryptor.analyze_protection(apk_path)
        
        print(f"\n{'='*60}")
        print(f"  PROTECTION ANALYSIS")
        print(f"{'='*60}")
        print(f"  Encrypted ZIP: {'Yes' if info['encrypted_zip'] else 'No'}")
        print(f"  Encrypted DEX: {'Yes' if info['encrypted_dex'] else 'No'}")
        print(f"  Packed: {'Yes' if info['packed'] else 'No'}")
        print(f"  Protection Type: {info['protection_type']}")
        
        if info['details']:
            print(f"\n  Details:")
            for detail in info['details']:
                print(f"    • {detail}")
        print(f"{'='*60}\n")
        
    elif command == 'decode':
        if len(sys.argv) < 3:
            print("[!] Usage: decode <manifest.xml>")
            return
        
        manifest_path = sys.argv[2]
        print(f"[*] Decoding manifest: {manifest_path}")
        
        try:
            with open(manifest_path, 'rb') as f:
                data = f.read()
            
            parser = AXMLParser(data)
            xml_content = parser.parse()
            
            output_path = manifest_path.replace('.xml', '_decoded.xml')
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(xml_content)
            
            print(f"[+] Decoded manifest saved to: {output_path}")
            print(f"\n{xml_content[:2000]}")
            if len(xml_content) > 2000:
                print(f"\n... (truncated, see {output_path} for full content)")
                
        except Exception as e:
            print(f"[!] Error: {e}")
    
    else:
        print(f"[!] Unknown command: {command}")


if __name__ == "__main__":
    main()
