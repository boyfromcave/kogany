// The body of zakurad's entry point (kogany: moved out of `main.rs` so that `koganyd`, the
// `ycash` build's binary, shares it; an included file cannot carry the crate's inner doc comment).

use zakurad::application::boot;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
const GLIBC_MALLOC_ARENA_MAX: i32 = 16;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(
    unsafe_code,
    reason = "calling glibc mallopt is required to bound allocator arena retention"
)]
fn limit_glibc_malloc_arenas() {
    if std::env::var_os("MALLOC_ARENA_MAX").is_some() {
        return;
    }

    // SAFETY: this process-global allocator setting is configured before worker threads start.
    let configured = unsafe { libc::mallopt(libc::M_ARENA_MAX, GLIBC_MALLOC_ARENA_MAX) };

    assert_ne!(
        configured, 0,
        "glibc accepts M_ARENA_MAX before worker threads start"
    );
}

#[cfg(target_arch = "x86_64")]
mod cpu_features;

/// kogany (Yugen): the CPU features `.cargo/config.toml` compiles the System B verifiers for, checked
/// once before anything else runs (the `yugen-verify-root` child included). Read from the CPU, not
/// with `is_x86_feature_detected!`, which answers from the build's own flags.
#[cfg(feature = "yugen")]
mod yugen_cpu {
    /// The documented minimum (docs/kogany.md "Minimum CPU", as ycash6's doc/yugen-node.md).
    pub(crate) const MINIMUM: &str = "x86-64 with PCLMULQDQ and SSE4.1 (Intel Westmere 2010, AMD \
        Bulldozer 2011, or later), or aarch64 with the Cryptographic Extension (AES and PMULL)";

    /// The required features this CPU lacks.
    #[allow(unsafe_code, reason = "getauxval reads the kernel's hardware capability word")]
    pub(crate) fn missing() -> Vec<&'static str> {
        #[allow(unused_mut)]
        let mut missing = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            // CPUID leaf 1, ECX: bit 1 PCLMULQDQ, bit 19 SSE4.1.
            let ecx = core::arch::x86_64::__cpuid(1).ecx;
            if ecx & (1 << 1) == 0 {
                missing.push("pclmulqdq");
            }
            if ecx & (1 << 19) == 0 {
                missing.push("sse4.1");
            }
        }
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        {
            // SAFETY: getauxval only reads the process's auxiliary vector.
            let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
            if hwcap & libc::HWCAP_AES == 0 {
                missing.push("aes");
            }
            if hwcap & libc::HWCAP_PMULL == 0 {
                missing.push("pmull");
            }
        }
        missing
    }

    /// Exits with an operator-facing explanation on a CPU without the features.
    #[inline(never)]
    #[allow(clippy::print_stderr, reason = "this runs before tracing is initialized")]
    pub(crate) fn exit_if_missing() {
        let missing = missing();
        if missing.is_empty() {
            return;
        }
        eprintln!(
            "koganyd cannot run on this CPU: it lacks {}. The Yugen proof verifiers are built for \
             the carry-less multiply instruction; the minimum is {MINIMUM}.",
            missing.join(", ")
        );
        std::process::exit(1);
    }
}

/// Process entry point for `zakurad`
#[cfg_attr(
    feature = "ycash",
    allow(clippy::print_stderr, reason = "the refusal exits before logging starts")
)]
fn main() {
    // kogany: first, before any Yugen verification (the root child included). The rest of the binary
    // is compiled for these features, so on an older CPU the process could in rare cases stop on an
    // illegal instruction before this line; std itself is not recompiled with them.
    #[cfg(feature = "yugen")]
    yugen_cpu::exit_if_missing();

    // kogany: a `ycash` build is the Ycash node, `koganyd`; under Zcash's name it refuses to run,
    // so `cargo install --features ycash` can never shadow a Zcash `zakurad` on the same host.
    #[cfg(feature = "ycash")]
    if env!("CARGO_BIN_NAME") != "koganyd" {
        eprintln!(
            "this zakurad was built with the ycash feature: it is the Ycash node, run it as koganyd"
        );
        std::process::exit(2);
    }

    // kogany (Yugen M5, M5-D2): `koganyd yugen-verify-root …` is the node's own child process
    // for one System B root verification (about 9.6 GB); it never boots the node.
    #[cfg(feature = "yugen")]
    {
        let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
        if args.get(1).is_some_and(|a| a == kogany_yugen::verify::root::SUBCOMMAND) {
            std::process::exit(kogany_yugen::verify::root::subcommand_main(
                args.get(2..).unwrap_or_default(),
            ));
        }
    }

    #[cfg(target_arch = "x86_64")]
    cpu_features::exit_if_cpu_lacks_pasta_assembly_features();

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    limit_glibc_malloc_arenas();

    // Enable backtraces by default for zakurad, but allow users to override it.
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        std::env::set_var("RUST_BACKTRACE", "1");
        // Disable library backtraces (i.e. eyre) to avoid performance hit for
        // non-panic errors, but allow users to override it.
        if std::env::var_os("RUST_LIB_BACKTRACE").is_none() {
            std::env::set_var("RUST_LIB_BACKTRACE", "0");
        }
    }
    boot();
}
