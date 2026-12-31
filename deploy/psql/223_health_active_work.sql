-- Queued or running work is no health finding any more: the class system.operations.active_work is gone (#698).
--
-- What people said about it goes too. A silence without an end would otherwise stay in the list of silences for good:
-- `vh health unsilence` refuses a class the server doesn't know.
--
-- Safe to run again.
DELETE FROM health_finding_state WHERE class = 'system.operations.active_work';
