package threatfeed

import (
	"bytes"
	"fmt"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/notify"
)

// notifyReport sends a daily or weekly report to the notifications that are set
// up to get it.
func (rpt *Reporter) notifyReport(interval reportInterval, report Report) {
	var ids []string
	switch interval {
	case daily:
		ids = rpt.settings().Daily.Notify
	case weekly:
		ids = rpt.settings().Weekly.Notify
	}
	if len(ids) == 0 {
		return
	}

	msg, err := newReportMessage(interval, report)
	if err != nil {
		console.Error(console.Feed, "Couldn't create the %s report email: %v", interval, err)
		return
	}
	rpt.db.notifier.Send(ids, msg)
}

// newReportMessage returns a report as an email.
func newReportMessage(interval reportInterval, report Report) (notify.Message, error) {
	data := struct {
		reportView
		Hostname string
	}{
		reportView: reportView{Report: report, Interval: interval},
		Hostname:   config.Hostname,
	}

	var text, html bytes.Buffer
	if err := reportTemplates.ExecuteTemplate(&text, "report.txt", data); err != nil {
		return notify.Message{}, err
	}
	if err := reportTemplates.ExecuteTemplate(&html, "report.html", data); err != nil {
		return notify.Message{}, err
	}
	return notify.Message{
		Subject: fmt.Sprintf("Deceptifeed %s report for %s", interval, report.Timestamp.Format("January 2, 2006")),
		Text:    text.String(),
		HTML:    html.String(),
	}, nil
}
