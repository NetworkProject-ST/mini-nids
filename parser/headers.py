import struct

PCAP_GLOBAL_HDR = struct.Struct("<IHHiIII")
PCAP_PKT_HDR = struct.Struct("<IIII")
ETH_HDR = struct.Struct("!6s6sH")
PCAPNG_BLK_HDR = struct.Struct("<II")
PCAPNG_EPB_HDR = struct.Struct("<IIIII")
