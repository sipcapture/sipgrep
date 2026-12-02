package sip

import (
	"fmt"
	"time"
)

// TimeIsOlder mimics sngrep timeval_is_older: returns true when t1 >= t2
func TimeIsOlder(t1, t2 time.Time) bool {
	return !t1.Before(t2)
}

// TimeToDate formats a timestamp as YYYY/MM/DD
func TimeToDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2006/01/02")
}

// TimeToTime formats a timestamp as HH:MM:SS.uuuuuu
func TimeToTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	lt := t.Local()
	return fmt.Sprintf("%s.%06d", lt.Format("15:04:05"), lt.Nanosecond()/1000)
}

// TimeToDuration returns the duration between two timestamps as m:ss
// right aligned in 7 columns
func TimeToDuration(start, end time.Time) string {
	if start.IsZero() || end.IsZero() {
		return ""
	}
	seconds := int(end.Unix() - start.Unix())
	return fmt.Sprintf("%7s", fmt.Sprintf("%d:%02d", seconds/60, seconds%60))
}

// TimeToDelta returns the signed difference between two timestamps
func TimeToDelta(start, end time.Time) string {
	if start.IsZero() || end.IsZero() {
		return ""
	}
	diff := end.Sub(start).Microseconds()
	sign := '+'
	if diff < 0 {
		sign = '-'
		diff = -diff
	}
	return fmt.Sprintf("%c%d.%06d", sign, diff/1000000, diff%1000000)
}
