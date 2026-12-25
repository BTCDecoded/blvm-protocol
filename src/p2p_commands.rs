//! Bitcoin P2P command names (payload type tags; 12-byte null-padded on the wire).

/// Wire command strings. Use in parsers and serializers so command literals stay consistent.
pub mod cmd {
    pub const ADDR: &str = "addr";
    pub const ADDRV2: &str = "addrv2";
    pub const ANCPKGINFO: &str = "ancpkginfo";
    pub const BANLIST: &str = "banlist";
    pub const BLOCK: &str = "block";
    pub const BLOCKTXN: &str = "blocktxn";
    pub const CFCHECKPT: &str = "cfcheckpt";
    pub const CFHEADERS: &str = "cfheaders";
    pub const CFILTER: &str = "cfilter";
    pub const CMPCTBLOCK: &str = "cmpctblock";
    pub const FEEFILTER: &str = "feefilter";
    pub const FILTEREDBLOCK: &str = "filtblock";
    pub const GETADDR: &str = "getaddr";
    pub const GETBANLIST: &str = "getbanlist";
    pub const GETBLOCKTXN: &str = "getblocktxn";
    pub const GETCFCHECKPT: &str = "getcfcheckpt";
    pub const GETCFHEADERS: &str = "getcfheaders";
    pub const GETCFILTERS: &str = "getcfilters";
    pub const GETDATA: &str = "getdata";
    pub const GETFILTEREDBLOCK: &str = "getfiltblock";
    pub const GETHEADERS: &str = "getheaders";
    pub const GETMODULE: &str = "getmodule";
    pub const GETMODULEBYHASH: &str = "getmodbyhash";
    pub const GETMODULELIST: &str = "getmodlist";
    pub const GETPAYMENTREQUEST: &str = "getpayreq";
    pub const GETPKGTXNS: &str = "getpkgtxns";
    pub const GETUTXOPROOF: &str = "getutxoproof";
    pub const GETUTXOSET: &str = "getutxoset";
    pub const GETUTXOCHUNK: &str = "getutxochunk";
    pub const GETUTXOTIP: &str = "getutxotip";
    pub const GETBLOCKS: &str = "getblocks";
    pub const HEADERS: &str = "headers";
    pub const INV: &str = "inv";
    pub const MESH: &str = "mesh";
    pub const MEMPOOL: &str = "mempool";
    pub const MODULE: &str = "module";
    pub const MODULEBYHASH: &str = "modulebyhash";
    pub const MODULEINV: &str = "moduleinv";
    pub const MODULELIST: &str = "modulelist";
    pub const NOTFOUND: &str = "notfound";
    pub const PAYMENT: &str = "payment";
    pub const PAYMENTACK: &str = "paymentack";
    pub const PAYMENTPROOF: &str = "paymentproof";
    pub const PAYMENTREQUEST: &str = "paymentreq";
    pub const PING: &str = "ping";
    pub const PKGTXN: &str = "pkgtxn";
    pub const PKGTXNREJECT: &str = "pkgtxnreject";
    pub const PKGTXNS: &str = "pkgtxns";
    pub const PONG: &str = "pong";
    pub const REQRECON: &str = "reqrecon";
    pub const REQSKT: &str = "reqskt";
    pub const REJECT: &str = "reject";
    pub const SENDCMPCT: &str = "sendcmpct";
    pub const SENDHEADERS: &str = "sendheaders";
    pub const SENDPACKAGES: &str = "sendpackages";
    pub const SENDPKGTXN: &str = "sendpkgtxn";
    pub const SENDTXRCNCL: &str = "sendtxrcncl";
    pub const SETTLEMENTNOTIFICATION: &str = "settlenotify";
    pub const SKETCH: &str = "sketch";
    pub const TX: &str = "tx";
    pub const UTXOPROOF: &str = "utxoproof";
    pub const UTXOSET: &str = "utxoset";
    pub const UTXOCHUNK: &str = "utxochunk";
    pub const UTXOTIP: &str = "utxotip";
    pub const VERACK: &str = "verack";
    pub const VERSION: &str = "version";
    pub const WTXIDRELAY: &str = "wtxidrelay";
}

#[cfg(test)]
mod tests {
    use super::cmd;

    #[test]
    fn shortened_commands_fit_the_twelve_byte_field() {
        for name in [
            cmd::FILTEREDBLOCK,
            cmd::GETFILTEREDBLOCK,
            cmd::GETMODULEBYHASH,
            cmd::GETMODULELIST,
            cmd::GETPAYMENTREQUEST,
            cmd::PAYMENTREQUEST,
            cmd::SETTLEMENTNOTIFICATION,
        ] {
            assert!(name.len() <= 12, "{name} is {} bytes", name.len());
        }
        for name in [
            "filteredblock",
            "getfilteredblock",
            "getmodulebyhash",
            "getmodulelist",
            "getpaymentrequest",
            "paymentrequest",
            "settlementnotification",
        ] {
            assert!(name.len() > 12, "{name}");
        }
    }
}
