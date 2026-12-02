package capture

// Datalink types (pcap DLT_* and file LINKTYPE_* values)
const (
	dltNull      = 0
	dltEN10MB    = 1
	dltIEEE802   = 6
	dltSLIP      = 8
	dltPPP       = 9
	dltFDDI      = 10
	dltRaw       = 12 // DLT_RAW on most platforms
	dltRawAlt    = 14 // DLT_RAW on OpenBSD
	dltSLIPBSDOS = 15
	dltPPPBSDOS  = 16
	dltPPPSerial = 50
	dltPPPEther  = 51
	ltRaw        = 101 // LINKTYPE_RAW (files)
	ltSLIPBSDOS  = 102
	ltPPPBSDOS   = 103
	dltLoop      = 108
	dltENC       = 109
	dltLinuxSLL  = 113
	dltIPNet     = 226
	ltIPv4       = 228
	ltIPv6       = 229
	dltNFLog     = 239
	dltLinuxSLL2 = 276
)

// DatalinkSize returns the link layer header size for a datalink, or -1
// when the datalink is not supported.
func DatalinkSize(link int) int {
	switch link {
	case dltEN10MB:
		return 14
	case dltIEEE802:
		return 22
	case dltLoop, dltNull:
		return 4
	case dltSLIP, dltSLIPBSDOS, ltSLIPBSDOS:
		return 16
	case dltPPP, dltPPPBSDOS, ltPPPBSDOS, dltPPPSerial, dltPPPEther:
		return 4
	case dltRaw, dltRawAlt, ltRaw, ltIPv4, ltIPv6:
		return 0
	case dltFDDI:
		return 21
	case dltENC:
		return 12
	case dltNFLog:
		return 4
	case dltLinuxSLL:
		return 16
	case dltLinuxSLL2:
		return 20
	case dltIPNet:
		return 24
	}
	return -1
}
