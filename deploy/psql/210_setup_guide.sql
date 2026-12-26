-- The setup guide (ops/SetupGuide.hpp): where it stands on this server. One row (id = 1), shared by every administrator.
--
-- status      new        a fresh install: the first administrator who signs in is led through it
--             offered    a server that was already in use when the guide arrived: one line offers it
--             started    somebody has begun; later: they chose to finish later
--             dismissed  nobody wants it; finished. It stays under Settings either way.
-- fresh       a fresh install: the guide opens with its recommendations chosen, elsewhere with what is set
-- question    where it was left
-- answers     question -> the choice that was confirmed. What applies is always config.yaml's value, never this.

CREATE TABLE IF NOT EXISTS setup_guide
(
    id         SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    status     VARCHAR(16) NOT NULL
        CHECK (status IN ('new', 'offered', 'started', 'later', 'dismissed', 'finished')),
    fresh      BOOLEAN     NOT NULL,
    question   VARCHAR(32),
    answers    JSONB       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(answers) = 'object'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by INTEGER REFERENCES users (id) ON DELETE SET NULL
);

-- A fresh install has no accounts yet when this runs.
INSERT INTO setup_guide (id, status, fresh)
SELECT 1, CASE WHEN used THEN 'offered' ELSE 'new' END, NOT used
FROM (SELECT EXISTS (SELECT 1 FROM users) AS used) AS server
ON CONFLICT (id) DO NOTHING;
