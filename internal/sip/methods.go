// sipgrep - SIP messages flow viewer
//
// (C) Homer Project 2014-2026 (http://www.sipcapture.org)
// Copyright (C) 2013-2026 Ivan Alonso (Kaian), Irontec S.L. (sngrep, original C code)
//
// This program is a Go port of sngrep (https://github.com/irontec/sngrep).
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

package sip

import "github.com/sipcapture/sipgrep/internal/setting"

// SIP request methods
const (
	MethodRegister = iota + 1
	MethodInvite
	MethodSubscribe
	MethodNotify
	MethodOptions
	MethodPublish
	MethodInfo
	MethodRefer
	MethodUpdate
	MethodKDMQ
	MethodMessage
	MethodCancel
	MethodBye
	MethodAck
	MethodPrack
	MethodUnknown
)

type code struct {
	id   int
	text string
}

var codes = []code{
	{MethodRegister, "REGISTER"},
	{MethodInvite, "INVITE"},
	{MethodSubscribe, "SUBSCRIBE"},
	{MethodNotify, "NOTIFY"},
	{MethodOptions, "OPTIONS"},
	{MethodPublish, "PUBLISH"},
	{MethodKDMQ, "KDMQ"},
	{MethodMessage, "MESSAGE"},
	{MethodCancel, "CANCEL"},
	{MethodBye, "BYE"},
	{MethodAck, "ACK"},
	{MethodPrack, "PRACK"},
	{MethodInfo, "INFO"},
	{MethodRefer, "REFER"},
	{MethodUpdate, "UPDATE"},
	{100, "100 Trying"},
	{180, "180 Ringing"},
	{181, "181 Call is Being Forwarded"},
	{182, "182 Queued"},
	{183, "183 Session Progress"},
	{199, "199 Early Dialog Terminated"},
	{200, "200 OK"},
	{202, "202 Accepted"},
	{204, "204 No Notification"},
	{300, "300 Multiple Choices"},
	{301, "301 Moved Permanently"},
	{302, "302 Moved Temporarily"},
	{305, "305 Use Proxy"},
	{380, "380 Alternative Service"},
	{400, "400 Bad Request"},
	{401, "401 Unauthorized"},
	{402, "402 Payment Required"},
	{403, "403 Forbidden"},
	{404, "404 Not Found"},
	{405, "405 Method Not Allowed"},
	{406, "406 Not Acceptable"},
	{407, "407 Proxy Authentication Required"},
	{408, "408 Request Timeout"},
	{409, "409 Conflict"},
	{410, "410 Gone"},
	{411, "411 Length Required"},
	{412, "412 Conditional Request Failed"},
	{413, "413 Request Entity Too Large"},
	{414, "414 Request-URI Too Long"},
	{415, "415 Unsupported Media Type"},
	{416, "416 Unsupported URI Scheme"},
	{417, "417 Unknown Resource-Priority"},
	{420, "420 Bad Extension"},
	{421, "421 Extension Required"},
	{422, "422 Session Interval Too Small"},
	{423, "423 Interval Too Brief"},
	{424, "424 Bad Location Information"},
	{428, "428 Use Identity Header"},
	{429, "429 Provide Referrer Identity"},
	{430, "430 Flow Failed"},
	{433, "433 Anonymity Disallowed"},
	{436, "436 Bad Identity-Info"},
	{437, "437 Unsupported Certificate"},
	{438, "438 Invalid Identity Header"},
	{439, "439 First Hop Lacks Outbound Support"},
	{470, "470 Consent Needed"},
	{480, "480 Temporarily Unavailable"},
	{481, "481 Call/Transaction Does Not Exist"},
	{482, "482 Loop Detected."},
	{483, "483 Too Many Hops"},
	{484, "484 Address Incomplete"},
	{485, "485 Ambiguous"},
	{486, "486 Busy Here"},
	{487, "487 Request Terminated"},
	{488, "488 Not Acceptable Here"},
	{489, "489 Bad Event"},
	{491, "491 Request Pending"},
	{493, "493 Undecipherable"},
	{494, "494 Security Agreement Required"},
	{500, "500 Server Internal Error"},
	{501, "501 Not Implemented"},
	{502, "502 Bad Gateway"},
	{503, "503 Service Unavailable"},
	{504, "504 Server Time-out"},
	{505, "505 Version Not Supported"},
	{513, "513 Message Too Large"},
	{580, "580 Precondition Failure"},
	{600, "600 Busy Everywhere"},
	{603, "603 Decline"},
	{604, "604 Does Not Exist Anywhere"},
	{606, "606 Not Acceptable"},
}

// MethodString returns the text of a method or response code
func MethodString(method int) string {
	for _, c := range codes {
		if c.id == method {
			return c.text
		}
	}
	return ""
}

// MethodFromString returns the method id from its text (or the response code)
func MethodFromString(method string) int {
	for _, c := range codes {
		if c.text == method {
			return c.id
		}
	}
	return setting.Atoi(method)
}
