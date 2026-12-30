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

	subject := fmt.Sprintf("Deceptifeed %s report for %s", interval, report.Timestamp.Format("January 2, 2006"))
	return newMessage(subject, "report", data)
}

// newAlertsMessage returns one or more alerts from the same rule as an email.
func newAlertsMessage(held heldAlerts) (notify.Message, error) {
	if held.Count == 1 {
		return newAlertMessage(held.First())
	}

	data := struct {
		heldAlerts
		Hostname string
	}{
		heldAlerts: held,
		Hostname:   config.Hostname,
	}
	subject := fmt.Sprintf("Deceptifeed alert: %s (%d alerts)", held.First().DisplayName(), held.Count)
	return newMessage(subject, "alerts", data)
}

// newAlertMessage returns an alert as an email.
func newAlertMessage(alert Alert) (notify.Message, error) {
	data := struct {
		Alert
		Hostname string
	}{
		Alert:    alert,
		Hostname: config.Hostname,
	}
	return newMessage("Deceptifeed alert: "+alert.Title(), "alert", data)
}

// newMessage returns an email that uses the .txt and .html templates with the
// given name.
func newMessage(subject string, name string, data any) (notify.Message, error) {
	var text, html bytes.Buffer
	if err := reportTemplates.ExecuteTemplate(&text, name+".txt", data); err != nil {
		return notify.Message{}, err
	}
	if err := reportTemplates.ExecuteTemplate(&html, name+".html", data); err != nil {
		return notify.Message{}, err
	}
	return notify.Message{Subject: subject, Text: text.String(), HTML: html.String()}, nil
}
