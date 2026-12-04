// sipgrep - SIP messages flow viewer
//
// (C) Homer Project 2014-2026 (http://www.sipcapture.org)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cli

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/sipcapture/sipgrep/internal/packet"
)

// DefaultFriendlyScannerUAC is the SipVicious default User-Agent (-J).
const DefaultFriendlyScannerUAC = "friendly-scanner"

// sipStop is the "stop scanning" SIP message of sipgrep 2.x. It is a
// well-formed 200 OK carrying the sentinel From tag that SipVicious
// recognises as a request to stop scanning the host that sent it; it is not
// an exploit. sipgrep only ever sends it in reply to a source that is
// actively scanning the local host (reactive, -J/-j), never to an arbitrary
// target.
const sipStop = "SIP/2.0 200 OK\r\n" +
	"Via: SIP/2.0/UDP 8.7.6.5:5061;branch=z9hG4bK-573841574;rport\r\n\r\n" +
	"Content-length: 0\r\n" +
	"From: \"100\"<sip:100@localhost>; tag=683a653a7901746865726501627965\r\n" +
	"User-agent: Telkom Box 2.4\r\n" +
	"To: \"100\"<sip:100@localhost>\r\n" +
	"Cseq: 1 REGISTER\r\n" +
	"Call-id: 469585712\r\n" +
	"Max-forwards: 70\r\n\r\n"

// sendStop replies to a scanner with the SipVicious stop message. dst is the
// source address of the packet the scanner sent us, so the reply goes only to
// the host that scanned us.
func (st *state) sendStop(dst packet.Address) {
	if dst.IP == "" || dst.Port == 0 {
		return
	}
	addr := net.JoinHostPort(dst.IP, strconv.Itoa(int(dst.Port)))
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "couldn't send stop packet to %s: %v\n", addr, err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(sipStop)); err != nil {
		fmt.Fprintf(os.Stderr, "couldn't send stop packet to %s: %v\n", addr, err)
		return
	}
	if st.o.quiet < 3 {
		fmt.Fprintf(st.o.info(), "Sending the stop packet to friendly scanner %s\n", addr)
	}
}
