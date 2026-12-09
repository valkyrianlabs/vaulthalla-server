-- Publishing to opaque copies in the background (#554 slice E2, part of #552): the retry state the core's publisher
-- service (mirror/opaque/PublishService.hpp, runtime service "OpaqueCopyPublisher") keeps per link, so the status shows
-- when the next attempt is due and a copy that has been behind for long raises a health finding across restarts.
--
--   opaque_link_publish.attempts         failed attempts in a row since the last one that left the copy current
--                                        (the backoff's exponent; 0 after a success or a manual sync's success)
--   opaque_link_publish.next_attempt_at  when the service tries the link again (NULL: nothing scheduled, or the
--                                        state is failed for a reason that needs a person and is not retried)
--   opaque_link_publish.behind_since     when the copy stopped being current (a publish started, or one failed) and
--                                        has not been current since; NULL while current or never published.
--                                        system.storage.opaque_copy_behind reads it.
--
-- Idempotent and safe on upgraded installs: columns added with defaults; nothing existing changes.

ALTER TABLE opaque_link_publish
    ADD COLUMN IF NOT EXISTS attempts        INTEGER     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS behind_since    TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_opaque_link_publish_behind ON opaque_link_publish (behind_since)
    WHERE behind_since IS NOT NULL;
