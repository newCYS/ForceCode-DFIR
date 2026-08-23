import type { Plugin } from "@opencode-ai/plugin"
import { fileIdentification } from "./tools/file-id"
import { stringsExtract } from "./tools/strings-grep"
import { exiftoolExtract } from "./tools/exiftool"
import { hashingTool, hashDirectory } from "./tools/hashing"
import { yaraScan, yaraCreateRule, yaraValidateRule } from "./tools/yara"
import { binwalkScan } from "./tools/binwalk"
import { Volatility } from "./tools/memory/volatility"
import { Sleuthkit } from "./tools/disk/sleuthkit"
import { Carving } from "./tools/disk/carving"
import { Tshark, Tcpflow } from "./tools/network/tshark"
import { sandboxExecute } from "./tools/sandbox/sandbox-execute"
import { Ghidra } from "./tools/re/ghidra"
import { Radare2 } from "./tools/re/radare2"
import { GdbBatch } from "./tools/re/gdb-batch"
import { Mobile } from "./tools/re/mobile"
import { VtHashLookup } from "./tools/virustotal"
import { MispLookup } from "./tools/intel/misp"
import { AbuseIPDBLookup } from "./tools/intel/abuseipdb"
import { ShodanLookup } from "./tools/intel/shodan"

export const DfirToolsPlugin: Plugin = async (_ctx, _options) => {
  return {
    tool: {
      file_identify: fileIdentification,
      strings_extract: stringsExtract,
      exiftool: exiftoolExtract,
      hash_file: hashingTool,
      hash_directory: hashDirectory,
      yara_scan: yaraScan,
      yara_create_rule: yaraCreateRule,
      yara_validate_rule: yaraValidateRule,
      binwalk: binwalkScan,
      volatility3: Volatility,
      sleuthkit: Sleuthkit,
      carving: Carving,
      tshark: Tshark,
      tcpflow: Tcpflow,
      sandbox_execute: sandboxExecute,
      ghidra: Ghidra,
      radare2: Radare2,
      gdb_batch: GdbBatch,
      mobile: Mobile,
      vt_hash_lookup: VtHashLookup,
      misp: MispLookup,
      abuseipdb: AbuseIPDBLookup,
      shodan: ShodanLookup,
    },
  }
}

export default DfirToolsPlugin
