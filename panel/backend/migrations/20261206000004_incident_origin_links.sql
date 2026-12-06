-- A managed (public status page) incident that the panel opened itself never knew what it was
-- about, so closing it relied on guesses:
--   * monitor incidents were closed by matching the title "<monitor name> is down", so renaming
--     the monitor while it was down (or deleting it) left the incident "investigating" on the
--     public page for good;
--   * incidents opened from an alert (server offline, service/container down, any critical
--     alert) were never closed at all when the alert resolved: `resolve_alert` writes to
--     `alerts` only, so the page kept announcing an outage that was over until a human closed it.
-- The origin is now a foreign key, and the closing lives in the database so every path that
-- resolves an alert or removes a monitor (panel, alert engine, API, cascade) is covered.
ALTER TABLE managed_incidents
    ADD COLUMN IF NOT EXISTS monitor_id UUID REFERENCES monitors(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS alert_id   UUID REFERENCES alerts(id)   ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_managed_incidents_monitor ON managed_incidents(monitor_id) WHERE monitor_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_managed_incidents_alert   ON managed_incidents(alert_id)   WHERE alert_id   IS NOT NULL;

-- Link the incidents that are open right now (same owner, exact generated title).
UPDATE managed_incidents mi
   SET monitor_id = m.id
  FROM monitors m
 WHERE mi.monitor_id IS NULL
   AND mi.user_id = m.user_id
   AND mi.title = m.name || ' is down'
   AND mi.status NOT IN ('resolved', 'postmortem');

CREATE OR REPLACE FUNCTION close_auto_incidents(p_monitor UUID, p_alert UUID, p_note TEXT) RETURNS void AS $$
DECLARE
    inc UUID;
BEGIN
    FOR inc IN
        UPDATE managed_incidents
           SET status = 'resolved', resolved_at = NOW(), updated_at = NOW()
         WHERE status NOT IN ('resolved', 'postmortem')
           AND ((p_monitor IS NOT NULL AND monitor_id = p_monitor)
             OR (p_alert   IS NOT NULL AND alert_id   = p_alert))
        RETURNING id
    LOOP
        INSERT INTO incident_updates (incident_id, status, message, author_email)
        VALUES (inc, 'resolved', p_note, 'system');
    END LOOP;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION alert_resolved_closes_incident() RETURNS trigger AS $$
BEGIN
    PERFORM close_auto_incidents(NULL, NEW.id, 'The alert that opened this incident has resolved');
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS alerts_resolved_close_incident ON alerts;
CREATE TRIGGER alerts_resolved_close_incident
    AFTER UPDATE OF status ON alerts
    FOR EACH ROW WHEN (NEW.status = 'resolved' AND OLD.status IS DISTINCT FROM 'resolved')
    EXECUTE FUNCTION alert_resolved_closes_incident();

CREATE OR REPLACE FUNCTION monitor_removed_closes_incident() RETURNS trigger AS $$
BEGIN
    PERFORM close_auto_incidents(OLD.id, NULL, 'The monitor was removed');
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS monitors_removed_close_incident ON monitors;
CREATE TRIGGER monitors_removed_close_incident
    BEFORE DELETE ON monitors
    FOR EACH ROW EXECUTE FUNCTION monitor_removed_closes_incident();
