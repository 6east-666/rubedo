rule Crypto_Miner_Strings
{
    meta:
        description = "Detects common cryptocurrency miner signatures"
        author = "Scout"
        severity = "high"

    strings:
        $pool1 = "stratum+tcp://" ascii
        $pool2 = "stratum+ssl://" ascii
        $pool3 = "stratum2+tcp://" ascii
        $xmr1 = "cryptonight" ascii nocase
        $xmr2 = "xmrig" ascii nocase
        $xmr3 = "monero" ascii nocase
        $xmr4 = "randomx" ascii nocase
        $mining1 = "mining.subscribe" ascii
        $mining2 = "mining.authorize" ascii
        $mining3 = "hashrate" ascii
        $wallet = /[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}/ ascii  // Monero address
        $eth_wallet = /0x[0-9a-fA-F]{40}/ ascii

    condition:
        2 of ($pool*) or
        (any of ($xmr*) and any of ($mining*)) or
        (any of ($pool*) and ($wallet or $eth_wallet))
}

rule Crypto_Miner_Config
{
    meta:
        description = "Cryptocurrency miner configuration file"
        author = "Scout"
        severity = "medium"

    strings:
        $cfg1 = "\"pool\"" ascii
        $cfg2 = "\"wallet\"" ascii
        $cfg3 = "\"coin\"" ascii
        $cfg4 = "\"algo\"" ascii
        $cfg5 = "\"threads\"" ascii
        $cfg6 = "\"donate-level\"" ascii

    condition:
        3 of them and filesize < 100KB
}
