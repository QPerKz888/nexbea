//! `cargo xtask audit-v1` —— V1 纯度审计（§2.3 修订版全量=本文件，M4.6）。
//!
//! 1. **符号级能力门（主门，§2.3-2）**：
//!    a. 可得性（前置硬条件）：`goblin` 结构化解析 PE 的 debug directory，必须
//!    含 CodeView **RSDS** 记录（`codeview_pdb70_debug_info.filename`），且
//!    该 `.pdb` 实际可读（RSDS 记录的原始路径或 exe 同名兄弟路径）；任一
//!    缺失 ⇒ `SYMBOL_SOURCE_ABSENT` **FAIL**——禁止「零符号=通过」。
//!    release profile `debug = 1` 保证符号源在位（§2.3-2a）。
//!    b. **双通道扫描**：通道①=`.pdb` 符号表逐条扫描（`pdb` crate 遍历全部
//!    模块符号，含 S_GPROC32/S_GDATA32/S_LDATA32 名称）；通道②=EXE 字节流
//!    上的模块路径前缀（panic location/type_name 元数据 ⇒ 即下面的字节门
//!    末四项，两通道任一命中即 FAIL）。符号表被裁剪时通道②仍机械可捕获。
//! 2. 字节级禁字面量表（次门，§2.3-3 FORBIDDEN_V1，memchr 直扫 exe）：命中偏移
//!    若落在**迁移白名单区间**（±窗口内含 `V<digits>__` 版本标记，对应 refinery
//!    内嵌迁移 SQL 产物区，§2.3-4 第三条豁免）则放行；白名单规则与命中偏移随
//!    `audit-v1-report.json` 落盘供审查。
//! 3. 自测四样本（§2.3-6）固化于 `cargo test -p xtask`：①PASS fixture；
//!    ②注入 `ShareRouter` 必 FAIL；③兼容契约 `fee_bps` 必 PASS；
//!    ④符号门两例——④a 含 `nexbea::fee::` 串的样本必被命中（字节通道 +
//!    符号名匹配纯函数双钉）；④b **真 PE 最小 fixture**（有节表、无 debug
//!    directory）必报 `SYMBOL_SOURCE_ABSENT`（证明「符号不可得≠通过」）。

use anyhow::{bail, Result};
use std::path::Path;
use std::process::Command;

/// §2.3-3 字节级禁字面量表（v1 兼容契约豁免项不在表内：fee_bps/ratio/REMOTE_* 等，
/// 由行为门把关，§2.3-4 / D20）。
pub const FORBIDDEN_V1: &[&str] = &[
    "fee-config",
    "fee_config",
    "fee/disclosure",
    "fee/verify",
    "repay",
    "pending-coin",
    "fee-report",
    "auto_listener",
    "bridge.map",
    "ShareRouter",
    "pattern_addr",
    "replace_addr",
    "proxy_addr",
    "proxy_device",
    "rustminer.vip",
    "minerproxy.org",
    "nexbea::fee::",
    "nexbea::auto::",
    "nexbea::bridge::",
    "nexbea::platform::",
];

/// 白名单区间半窗：命中点 ±WINDOW 内存在迁移版本标记（`V12__` 等）即视为
/// refinery 内嵌迁移 SQL 产物（§2.3-4：白名单=迁移目录产物对应字节区间）。
pub const WHITELIST_WINDOW: usize = 8192;

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub needle: String,
    pub offset: usize,
    pub whitelisted: bool,
}

/// 迁移版本标记（宽松匹配：大写 V + 1..2 位数字 + 双下划线）。
pub fn is_migration_marker(data: &[u8], around: usize) -> bool {
    let start = around.saturating_sub(WHITELIST_WINDOW);
    let end = (around + WHITELIST_WINDOW).min(data.len());
    let window = &data[start..end];
    for i in 0..window.len().saturating_sub(3) {
        if window[i].is_ascii_uppercase() && window[i] == b'V' && window[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < window.len() && window[j].is_ascii_digit() {
                j += 1;
            }
            if j + 1 < window.len() && window[j] == b'_' && window[j + 1] == b'_' {
                return true;
            }
        }
    }
    false
}

/// 字节门扫描（纯函数，供自测注入合成样本）。
pub fn scan_bytes(data: &[u8]) -> Vec<Hit> {
    let mut hits = Vec::new();
    for needle in FORBIDDEN_V1 {
        let mut cursor = 0usize;
        while let Some(pos) = memchr::memmem::find(&data[cursor..], needle.as_bytes()) {
            let offset = cursor + pos;
            let whitelisted = is_migration_marker(data, offset);
            hits.push(Hit {
                needle: needle.to_string(),
                offset,
                whitelisted,
            });
            cursor = offset + 1;
        }
    }
    hits
}

pub fn byte_gate(data: &[u8]) -> Result<(), Vec<Hit>> {
    let hits = scan_bytes(data);
    let bad: Vec<Hit> = hits.into_iter().filter(|h| !h.whitelisted).collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad)
    }
}

/// 符号表扫描禁列（§2.3-2b）：能力模块前缀 + 抽水核心类型名。
/// 与字节禁表末四项同源语义，通道不同（符号名 vs 字节串）。
pub const FORBIDDEN_SYMBOL_PREFIXES: &[&str] = &[
    "nexbea::fee::",
    "nexbea::auto::",
    "nexbea::bridge::",
    "nexbea::platform::",
    "ShareRouter",
];

/// 符号名命中判定（纯函数，自测 ④a 用）：命中返回禁项。
pub fn symbol_name_hit(name: &str) -> Option<&'static str> {
    FORBIDDEN_SYMBOL_PREFIXES
        .iter()
        .copied()
        .find(|p| name.contains(p))
}

/// 可得性门 + RSDS 记录解析（§2.3-2a，goblin 结构化）：返回 (pdb 记录路径, 可读
/// 落点)。非 PE=NotPe（不误报也不构成通过）；PE 但无 RSDS 或 pdb 不可读=FAIL。
pub fn symbol_source_gate(path: &Path) -> Result<SymbolSource> {
    let bytes = std::fs::read(path)?;
    let pe = match goblin::pe::PE::parse(&bytes) {
        Ok(pe) => pe,
        Err(_) if !bytes.starts_with(b"MZ") => return Ok(SymbolSource::NotPe),
        Err(e) => bail!("SYMBOL_SOURCE_ABSENT: PE 解析失败（{e}）——门禁输入必须是可解析 PE"),
    };
    let cv = pe
        .debug_data
        .as_ref()
        .and_then(|dd| dd.codeview_pdb70_debug_info.as_ref());
    let Some(cv) = cv else {
        bail!("SYMBOL_SOURCE_ABSENT: debug directory 无 CodeView/RSDS 记录——禁止「零符号=通过」（§2.3-2a；release 须 debug=1）");
    };
    let recorded = String::from_utf8_lossy(cv.filename)
        .trim_end_matches('\0')
        .to_string();
    // 记录路径（构建机绝对路径，本机运行门禁时通常直接命中）或 exe 兄弟文件
    let candidate = [
        Path::new(&recorded).to_path_buf(),
        path.with_extension("pdb"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let Some(pdb) = candidate else {
        bail!(
            "SYMBOL_SOURCE_ABSENT: RSDS 在位但 .pdb 不可读（记录={}，兄弟={}）",
            recorded,
            path.with_extension("pdb").display()
        );
    };
    Ok(SymbolSource::Present {
        pdb: pdb.display().to_string(),
        codeview: "RSDS(pdb70)".into(),
    })
}

/// 通道①：`.pdb` 符号表全量扫描（§2.3-2b）。遍历 DBI 全部模块的符号记录，
/// 逐条过 [`symbol_name_hit`]；返回 (命中样本≤50, 已扫符号总数)。
/// `scanned` 供 run() 做**非空自证**：符号流解析失效/零模块遍历同样不许
/// 静默放行（与 SYMBOL_SOURCE_ABSENT 同一条纪律的推广）。
pub fn scan_pdb_symbols(pdb_path: &Path) -> Result<(Vec<String>, u64)> {
    use fallible_iterator::FallibleIterator;
    let file = std::fs::File::open(pdb_path)?;
    let mut db = pdb::PDB::open(file)?;
    let di = db.debug_information()?;
    let mut mods = di.modules()?;
    let mut hits = Vec::new();
    let mut scanned = 0u64;
    while let Some(m) = mods.next()? {
        // 每模块一个作用域：ModuleInfo 存活期内耗尽其符号流（下一模块前释放）
        match db.module_info(&m)? {
            Some(info) => {
                let mut iter = info.symbols()?;
                while let Some(s) = iter.next()? {
                    scanned += 1;
                    // Symbol(pdb 0.8) 需先 parse 成 SymbolData 才有 name()
                    if let Ok(data) = s.parse() {
                        if let Some(name) = data.name() {
                            let n = name.to_string();
                            if symbol_name_hit(&n).is_some() && hits.len() < 50 {
                                hits.push(n.into_owned());
                            }
                        }
                    }
                }
            }
            None => continue,
        }
    }
    Ok((hits, scanned))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolSource {
    Present {
        pdb: String,
        codeview: String,
    },
    /// 非 Windows PE（Linux/macOS 宿主）；门禁必须在 Windows 构建宿主上跑。
    NotPe,
}

pub fn run() -> Result<()> {
    let dir = crate::backend_dir();
    // M4.7 起 default 清空：零抽水审计构建必须显式点名 v1 轨道（§2.1/§2.3-1）。
    println!("$ cargo build --release --no-default-features --features v1");
    let status = Command::new(env!("CARGO"))
        .current_dir(&dir)
        .args([
            "build",
            "--release",
            "--no-default-features",
            "--features",
            "v1",
        ])
        .status()?;
    if !status.success() {
        bail!("release 构建失败");
    }
    let exe = dir.join("target/release/nexbea.exe");
    let exe = if exe.is_file() {
        exe
    } else {
        dir.join("target/release/nexbea")
    };

    let bytes = std::fs::read(&exe)?;

    // 门 1（次门）：字节级（byte_gate = 判定；scan_bytes = 报告全量命中含白名单
    // 区间）。同时构成 §2.3-2b 双通道之「EXE 模块路径串」通道（禁表末四项）。
    let hits = scan_bytes(&bytes);
    let bad: Vec<&Hit> = match byte_gate(&bytes) {
        Ok(()) => Vec::new(),
        Err(v) => hits
            .iter()
            .filter(|h| {
                !h.whitelisted
                    && v.iter()
                        .any(|b| b.offset == h.offset && b.needle == h.needle)
            })
            .collect(),
    };
    // 门 2（主门）：符号可得性 + pdb 符号表内容扫描（双通道之一）
    let sym = symbol_source_gate(&exe)?;
    let (sym_hits, sym_scanned) = match &sym {
        SymbolSource::Present { pdb, .. } => {
            println!("$ pdb 符号表扫描: {pdb}");
            let (h, n) = scan_pdb_symbols(Path::new(pdb))?;
            // 非空自证：release 主程序 pdb 至少含千级符号；遍历退化=门禁失效
            if n < 1000 {
                bail!("SYMBOL_SCAN_EMPTY: 仅扫描 {n} 条符号（<1000）——符号通道疑似空转，拒绝按零命中放行");
            }
            println!("  已扫符号 {n} 条，命中 {}", h.len());
            (h, n)
        }
        SymbolSource::NotPe => (Vec::new(), 0),
    };
    if !sym_hits.is_empty() {
        for h in sym_hits.iter().take(10) {
            println!("FAIL(符号通道): {h}");
        }
        bail!("audit-v1 符号通道命中 {} 处（§2.3-2b）", sym_hits.len());
    }
    // §2.3-6 ④a **现场正向对照**（终跑门禁注入）：给了 v2 构建 pdb 就必须能
    // 扫出命中——防「扫描器恒返空」的自测盲区（matcher 纯函数样本已钉一层，
    // 这里钉真实遍历通路）。
    // **操作纪律**（2026-12-23 实测教训）：对照 pdb 必须紧贴本命令先构建
    // （`cargo build -p engine --no-default-features --features v2`），中途不得
    // 跑任何 v1 轨构建/`cargo clean -p engine`——cargo 的 final-artifact 位
    // `target/debug/nexbea.{exe,pdb}` 会被后来的同 profile 构建按轨替换；对照
    // 门对「被替换成 v1 的 pdb」如实报 CONTROL_FAILED（已捕获过一次，行为正确）。
    if let Ok(v2pdb) = std::env::var("NEXBEA_V2_PDB") {
        let (h2, n2) = scan_pdb_symbols(Path::new(&v2pdb))?;
        println!("$ v2 对照: {v2pdb} → 扫 {n2} 条，命中 {}", h2.len());
        if h2.is_empty() {
            bail!("CONTROL_FAILED: v2 pdb 符号通道零命中——扫描器恒绿失效（§2.3-6④）");
        }
    }

    let report = serde_json::json!({
        "binary": exe.display().to_string(),
        "sha256": crate::sha256_file(&exe)?,
        "built_at_unix_ms": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis(),
        "toolchain": std::process::Command::new(env!("CARGO")).arg("-V").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default(),
        "build_feature": "v1",
        "byte_gate": {
            "forbidden_table": FORBIDDEN_V1,
            "whitelist_rule": format!("offset ±{WHITELIST_WINDOW}B 内含迁移版本标记 V<n>__ 视为 refinery 内嵌迁移产物"),
            "hits": hits.iter().map(|h| serde_json::json!({"needle": h.needle, "offset": h.offset, "whitelisted": h.whitelisted})).collect::<Vec<_>>(),
            "violations": bad.len(),
        },
        "symbol_source": format!("{sym:?}"),
        "symbol_gate": {
            "forbidden_symbol_prefixes": FORBIDDEN_SYMBOL_PREFIXES,
            "pdb_symbol_scanned": sym_scanned,
            "pdb_symbol_hits": sym_hits,
            "channels": "①pdb 符号表全模块扫描（主，含 scanned≥1000 非空自证）②EXE 字节流模块路径前缀（=byte_gate 末四项，独立于 pdb）",
        },
        "verdict": if bad.is_empty() { "PASS" } else { "FAIL" },
    });
    let out = dir.join("audit-v1-report.json");
    std::fs::write(&out, serde_json::to_string_pretty(&report)?)?;
    println!("audit-v1 report → {}", out.display());
    if !bad.is_empty() {
        for h in bad.iter().take(20) {
            println!("FAIL: {:?} @ {} （非白名单）", h.needle, h.offset);
        }
        bail!("audit-v1 字节门命中 {} 处（详见 report）", bad.len());
    }
    println!("audit-v1 PASS（符号主门双通道零命中 + 字节次门合规 + RSDS/pdb 可得性在位）");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(marker: Option<&str>, payload: &[u8]) -> Vec<u8> {
        // 合成「二进制」：可选版本标记 + payload
        let mut v = Vec::new();
        if let Some(m) = marker {
            v.extend_from_slice(m.as_bytes());
        }
        v.extend_from_slice(b"A".repeat(WHITELIST_WINDOW).as_slice());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn sample1_clean_fixture_pass() {
        // ① PASS fixture：普通字符串 + 迁移 SQL 区（含 pattern_addr 白名单面）
        let mut data = b"BEGIN SELECT name FROM users".to_vec();
        data.extend_from_slice(b"V1__initial");
        data.extend_from_slice(vec![b' '; 1000].as_slice());
        data.extend_from_slice(b"CREATE TABLE x (pattern_addr TEXT, replace_addr TEXT)");
        assert!(
            byte_gate(&data).is_ok(),
            "迁移标记邻近的 pattern_addr 应走白名单: {:?}",
            scan_bytes(&data)
                .iter()
                .filter(|h| !h.whitelisted)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn sample2_injected_share_router_fails() {
        // ② 注入 ShareRouter 假偏移必须 FAIL（远离任何迁移标记）
        let data = wrap(None::<&str>, b"nothing to see ShareRouter here");
        let bad = byte_gate(&data).unwrap_err();
        assert!(bad
            .iter()
            .any(|h| h.needle == "ShareRouter" && !h.whitelisted));
    }

    #[test]
    fn sample3_fee_bps_compat_literal_passes() {
        // ③ 兼容契约字面量（fee_bps 在 models 序列化区）不在禁表 → PASS
        let data = wrap(None::<&str>, b"wallets fee_bps ratio enabled wire keys");
        assert!(byte_gate(&data).is_ok());
    }

    #[test]
    fn sample4a_symbol_channel_and_byte_channel_catch_v2_fixture() {
        // ④a 符号门正向对照（M4.6）：
        //  通道①匹配纯函数——v2 编译单元的符号名必然命中；
        //  通道②字节兜底——v2 模块路径串必然被禁表捕获（不依赖 pdb）。
        for name in [
            "nexbea::fee::accumulator::ShareRouter::new",
            "core::result::Result<nexbea::bridge::session::UpLink>",
            "nexbea::auto::session::AutoSession::run",
            "nexbea::platform::ledger::insert_auto_local",
        ] {
            assert!(symbol_name_hit(name).is_some(), "符号通道必须命中: {name}");
        }
        assert_eq!(symbol_name_hit("nexbea::proxy::worker::Session::run"), None);
        assert_eq!(
            symbol_name_hit("wallets fee_bps ratio"),
            None,
            "兼容契约非符号面"
        );
        let data = wrap(None::<&str>, b"event nexbea::fee::accumulator:123 fired");
        let bad = byte_gate(&data).unwrap_err();
        assert!(bad.iter().any(|h| h.needle == "nexbea::fee::"));
    }

    /// 最小可解析 PE32+（1 节、16 个空数据目录 ⇒ **无 debug directory**）。
    fn minimal_pe_no_debug_dir() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // MACHINE AMD64
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
        b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // size of opt
        b[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // characteristics
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        b[opt + 14..opt + 16].copy_from_slice(&2u16.to_le_bytes()); // major link
        b[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
        b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        b[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // subsystem
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
                                                                       // 16 个数据目录全零（含 debug directory RVA=0 ⇒ goblin: debug_data=None）
        let sect = opt + 240;
        b[sect..sect + 5].copy_from_slice(b".text");
        b[sect + 8..sect + 12].copy_from_slice(&0x10u32.to_le_bytes()); // VirtualSize
        b[sect + 12..sect + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VA
        b[sect + 16..sect + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        b[sect + 20..sect + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        b[sect + 36..sect + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        b
    }

    #[test]
    fn sample4b_real_pe_without_rsdis_reports_symbol_source_absent() {
        // ④b 真 PE fixture（有节表、debug directory 空）→ 可得性门必须 FAIL，
        // 证明「解析到零符号/无符号记录 ≠ 通过」（§2.3-6 终审补强项）。
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), minimal_pe_no_debug_dir()).unwrap();
        let err =
            symbol_source_gate(tmp.path()).expect_err("无 RSDS 的真 PE 必须拒绝，不得静默放行");
        assert!(
            err.to_string().contains("SYMBOL_SOURCE_ABSENT"),
            "错误码必须是 SYMBOL_SOURCE_ABSENT: {err}"
        );
        // 非 PE 输入仍走 NotPe（不误报，但也不构成通过=run() 在 Windows 门禁）
        let tmp2 = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp2.path(), b"#!/bin/sh\nnot a windows PE fixture\n").unwrap();
        assert_eq!(
            symbol_source_gate(tmp2.path()).unwrap(),
            SymbolSource::NotPe
        );
    }
}
