package db

// ExpiredSessionsSQL and ScheduledSessionsSQL expose the retention queries so tests can check their query plans.
const (
	ExpiredSessionsSQL   = expiredSessions
	ScheduledSessionsSQL = scheduledSessions
)
