import os
import re
import math
import hashid
import hashlib
import json
import zipfile
import shutil
from datetime import datetime, timezone
import yaml
import pefile
import yara

class MarsAnalyzer:
    def __init__(self, target_path, config_path="config/workflow.yaml"):
        self.target_path = os.path.abspath(target_path)
        self.results = {}

        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)

        # Create necessary directories
        os.makedirs(self.config['global']['output_dir'], exist_ok=True)
        self.scratch_root = os.path.abspath(self.config['global']['scratch_dir'])

    def run_pipeline(self):
        """Orchestrates structural intake, unpacking, and parsing pipelines."""
        # 4.1 Sample Intake Module
        if not self._run_intake():
            return None

        analysis_id = self.results['intake']['analysis_id']

        # 4.2 Package Analysis Module
        extracted_targets = []
        if self.config['modules']['package']['enabled'] and self.results['intake']['file_extension'] == '.zip':
            extracted_targets = self._run_package_analysis(analysis_id)

        # 4.3 Static Analysis Module
        if self.config['modules']['static_analysis']['enabled']:
            self.results['static_analysis'] = {}

            # If the primary file is an executable/library, analyze it directly
            if self.results['intake']['file_extension'] in ['.exe', '.dll']:
                self.results['static_analysis'][self.results['intake']['original_filename']] = self._analyze_pe(self.target_path)

            # Also analyze any actionable targets discovered inside a package container
            for item in extracted_targets:
                if item['path'].lower().endswith(('.exe', '.dll')):
                    rel_lineage = item['lineage_path']
                    self.results['static_analysis'][rel_lineage] = self._analyze_pe(item['path'])

        # Clean up temporary storage frames
        if os.path.exists(os.path.join(self.scratch_root, analysis_id)):
            shutil.rmtree(os.path.join(self.scratch_root, analysis_id))

        return self.results

    # ==========================================
    # 4.1 SAMPLE INTAKE MODULE
    # ==========================================
    def _run_intake(self):
        file_size = os.path.getsize(self.target_path)
        if file_size > self.config['global']['max_file_size_bytes']: # FR-INT-01
            print(f"[-] Evaluation Blocked: File size exceeds maximum 5 GB boundary.")
            return False

        ext = os.path.splitext(self.target_path)[1].lower()
        if ext not in self.config['global']['allowed_extensions']: # FR-INT-02
            print(f"[-] Evaluation Blocked: Explicit file format constraint mismatch ({ext}).")
            return False

        analysis_id = self._generate_sequential_id() # FR-INT-05
        hashes = self._compute_simultaneous_hashes() # FR-INT-03

        with open(self.target_path, 'rb') as f:
            magic_bytes = f.read(4).hex().upper() # FR-INT-04

        creation_time = datetime.fromtimestamp(os.path.getctime(self.target_path), timezone.utc).isoformat()

        self.results['intake'] = {
            'analysis_id': analysis_id,
            'original_filename': os.path.basename(self.target_path),
            'file_size_bytes': file_size,
            'file_extension': ext,
            'magic_bytes_hex': magic_bytes,
            'creation_timestamp': creation_time,
            'cryptographic_signatures': hashes
        }
        return True

    def _generate_sequential_id(self):
        counter_file = self.config['global']['counter_file']
        counter = 1000
        if os.path.exists(counter_file):
            with open(counter_file, 'r') as f:
                counter = int(f.read().strip()) + 1
        with open(counter_file, 'w') as f:
            f.write(str(counter))
        return f"MARS-{counter}"

    def _compute_simultaneous_hashes(self):
        md5, sha1, sha256, sha512 = hashlib.md5(), hashlib.sha1(), hashlib.sha256(), hashlib.sha512()
        with open(self.target_path, 'rb') as f:
            while chunk := f.read(1048576): # 1MB block buffers for 5GB support
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                sha512.update(chunk)
        return {'md5': md5.hexdigest(), 'sha1': sha1.hexdigest(), 'sha256': sha256.hexdigest(), 'sha512': sha512.hexdigest()}

    # ==========================================
    # 4.2 PACKAGE ANALYSIS MODULE
    # ==========================================
    def _run_package_analysis(self, analysis_id):
        session_scratch = os.path.join(self.scratch_root, analysis_id)
        os.makedirs(session_scratch, exist_ok=True)

        inventory = []
        targets_found = []
        max_depth = self.config['modules']['package']['max_recursion_depth']
        target_exts = self.config['modules']['package']['target_extensions']

        def extract_recursive(zip_path, current_out_dir, depth):
            if depth > max_depth: # FR-PKG-01
                return
            try:
                with zipfile.ZipFile(zip_path, 'r') as z:
                    z.extractall(current_out_dir)
                    for member in z.namelist():
                        full_extracted_path = os.path.join(current_out_dir, member)
                        if os.path.isdir(full_extracted_path):
                            continue

                        # Handle nested zip structures
                        if member.lower().endswith('.zip'):
                            nested_dir = os.path.join(current_out_dir, f"{member}_unpacked")
                            os.makedirs(nested_dir, exist_ok=True)
                            extract_recursive(full_extracted_path, nested_dir, depth + 1)

            except Exception as e:
                print(f"[-] Package Extraction Failure on {zip_path}: {e}")

        # Execute extraction matrix
        extract_recursive(self.target_path, session_scratch, 1)

        # Enumerate and catalogue extracted tracking architecture
        for root, _, files in os.walk(session_scratch):
            for file in files:
                if file.lower().endswith('.zip_unpacked') or file.lower().endswith('.zip'):
                    continue

                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, session_scratch) # FR-PKG-04
                file_ext = os.path.splitext(file)[1].lower()

                # Generate single individual SHA256 hashes (FR-PKG-03)
                sha256_engine = hashlib.sha256()
                with open(full_path, 'rb') as f:
                    while chunk := f.read(65536):
                        sha256_engine.update(chunk)
                f_hash = sha256_engine.hexdigest()

                is_flagged = file_ext in target_exts # FR-PKG-02

                asset_entry = {
                    'lineage_path': rel_path,
                    'file_extension': file_ext,
                    'sha256': f_hash,
                    'inventory_flagged_target': is_flagged
                }
                inventory.append(asset_entry)

                if is_flagged:
                    targets_found.append({'path': full_path, 'lineage_path': rel_path})

        self.results['package_inventory'] = inventory
        return targets_found

    # ==========================================
    # 4.3 STATIC ANALYSIS MODULE
    # ==========================================
    def _analyze_pe(self, file_path):
        pe_report = {}
        try:
            pe = pefile.PE(file_path)
        except Exception as e:
            return {'error': f"File matching execution pattern failed PE compilation checks: {e}"}

        # FR-STA-02: PE Header Parsing
        timestamp = pe.FILE_HEADER.TimeDateStamp
        compile_time = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        pe_report['pe_headers'] = {
            'dos_header_lfanew_offset': pe.DOS_HEADER.e_lfanew,
            'coff_machine_type': hex(pe.FILE_HEADER.Machine),
            'coff_characteristics': hex(pe.FILE_HEADER.Characteristics),
            'compile_timestamp': compile_time,
            'optional_header_magic': hex(pe.OPTIONAL_HEADER.Magic),
            'address_of_entry_point': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        }

        # FR-STA-03: Security Mitigation Enumeration
        dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
        pe_report['security_mitigations'] = {
            'Data_Execution_Prevention_DEP': bool(dll_chars & 0x0100),
            'Address_Space_Layout_Randomization_ASLR': bool(dll_chars & 0x0040),
            'Control_Flow_Guard_CFG': bool(dll_chars & 0x4000),
            'Safe_Structured_Exception_Handling_SafeSEH': not bool(dll_chars & 0x0400)
        }

        # FR-STA-04: Section Entropy Evaluation
        pe_report['sections'] = []
        entropy_threshold = self.config['modules']['static_analysis']['high_entropy_threshold']
        for section in pe.sections:
            name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
            entropy_val = self._calculate_shannon_entropy(section.get_data())
            pe_report['sections'].append({
                'section_name': name,
                'entropy_value': round(entropy_val, 3),
                'obfuscated_or_compressed_flag': entropy_val >= entropy_threshold
            })

        # FR-STA-05: Suspicious Import Tracking
        target_apis = [api.encode('utf-8') for api in self.config['modules']['static_analysis']['target_apis']]
        flagged_apis = []
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8', errors='ignore')
                for imp in entry.imports:
                    if imp.name in target_apis:
                        flagged_apis.append({'library': dll_name, 'api_function': imp.name.decode('utf-8')})
        pe_report['suspicious_imports'] = flagged_apis

        # FR-STA-06: Automated String Extraction Layouts
        pe_report['extracted_string_indicators'] = self._extract_regex_indicators(file_path)

        # FR-STA-07 & FR-STA-08: Local YARA Processing and Tradecraft Identifiers
        pe_report['yara_signatures'] = self._execute_yara(file_path)

        # FR-STA-01: Manifest Privileges Parsing
        pe_report['manifest_privileges'] = self._parse_manifest_privileges(pe)

        return pe_report

    def _calculate_shannon_entropy(self, data):
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        for count in freq:
            if count > 0:
                p = float(count) / length
                entropy -= p * math.log(p, 2)
        return entropy

    def _extract_regex_indicators(self, file_path):
        try:
            with open(file_path, 'rb') as f:
                raw = f.read().decode('ascii', errors='ignore')
        except:
            return {}

        # Performance-constrained regex extractions
        ipv4 = list(set(re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', raw)))[:25]
        ipv6 = list(set(re.findall(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b', raw)))[:25]
        urls = list(set(re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', raw)))[:25]
        emails = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', raw)))[:25]
        registry = list(set(re.findall(r'(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[A-Za-z0-9_\\]+', raw)))[:25]

        return {'ipv4': ipv4, 'ipv6': ipv6, 'urls_domains': urls, 'corporate_emails': emails, 'registry_hive_paths': registry}

    def _execute_yara(self, file_path):
        rule_path = self.config['modules']['static_analysis']['yara_rules_path']
        if not os.path.exists(rule_path):
            return ["Configuration Warning: Local ruleset file missing"]
        try:
            compiled_rules = yara.compile(filepath=rule_path)
            matches = compiled_rules.match(file_path)
            return [match.rule for match in matches]
        except Exception as e:
            return [f"YARA Execution Error: {e}"]

    def _parse_manifest_privileges(self, pe):
        manifest_text = None
        if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if resource_type.id == 24: # RT_MANIFEST Code
                    for resource_id in resource_type.directory.entries:
                        for resource_lang in resource_id.directory.entries:
                            offset = resource_lang.data.struct.OffsetToData
                            size = resource_lang.data.struct.Size
                            manifest_text = pe.get_memory_mapped_image()[offset:offset+size].decode('utf-8', errors='ignore')
                            break
        if not manifest_text:
            return {"status": "No XML Manifest Resource Found"}

        # Extraction logic matching requested execution level attributes
        exec_level = re.search(r'requestedExecutionLevel\s+level=["\']([^"\']+)["\']', manifest_text)
        ui_access = re.search(r'requestedExecutionLevel\s+[^>]*uiAccess=["\']([^"\']+)["\']', manifest_text)

        return {
            'raw_manifest_xml_extracted': True,
            'requested_execution_level': exec_level.group(1) if exec_level else "asInvoker (Default/Undetected)",
            'ui_access_attribute': ui_access.group(1) if ui_access else "false"
        }