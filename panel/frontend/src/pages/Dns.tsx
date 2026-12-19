import { useState, useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../context/AuthContext";
import ConfirmDialog from "../components/ConfirmDialog";

interface DnsZone {
  id: string;
  user_id?: string;
  domain: string;
  provider: string;
  cf_zone_id?: string;
  created_at: string;
  owner_email?: string;
  owner_role?: string;
}

interface DnsRecord {
  id: string;
  type: string;
  name: string;
  content: string;
  ttl: number;
  proxied?: boolean;
  priority?: number;
}

interface PropagationResult {
  name: string;
  type: string;
  results: { label: string; resolver: string; value: string; found: boolean }[];
  fully_propagated: boolean;
  propagated: number;
  total: number;
}

interface HealthCheckResult {
  domain: string;
  checks?: { check: string; status: string; detail: string }[];
  pass: number;
  fail: number;
  total: number;
}

interface DnssecKey {
  id: number;
  keytype: string;
  active: boolean;
  published: boolean;
  flags: number;
  protocol?: number | null;
  algorithm_id?: number | null;
  algorithm: string;
  bits?: number | null;
  key_tag?: number | null;
  public_key: string;
  dnskey: string;
  ds: string[];
}

interface DnssecStatus {
  supported: boolean;
  manageable?: boolean;
  provider?: string;
  active: boolean;
  status?: string;
  nsec3param?: string;
  api_rectify?: boolean;
  ds_record?: string | null;
  key_tag?: number | null;
  algorithm?: string | null;
  keys?: DnssecKey[];
}

interface ChangelogData {
  entries?: { action: string; details: string; user: string; time: string }[];
}

interface AnalyticsData {
  supported: boolean;
  available: boolean;
  total_queries?: number;
  avg_response_ms?: number;
  by_type?: { type: string; queries: number }[];
  message?: string;
}

const RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"];

export default function Dns() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const isClient = user?.role === "client";
  const [zones, setZones] = useState<DnsZone[]>([]);
  const [allUserZones, setAllUserZones] = useState(false);
  const [providers, setProviders] = useState<{ cloudflare: boolean; powerdns: boolean }>({ cloudflare: true, powerdns: true });
  const [selectedZone, setSelectedZone] = useState<DnsZone | null>(null);
  const [transferTargets, setTransferTargets] = useState<{ id: string; email: string; role: string }[]>([]);
  const [showZoneTransfer, setShowZoneTransfer] = useState(false);
  const [transferEmail, setTransferEmail] = useState("");
  const [transferToken, setTransferToken] = useState("");
  const [transferringZone, setTransferringZone] = useState(false);
  const [showCredentialsForm, setShowCredentialsForm] = useState(false);
  const [credToken, setCredToken] = useState("");
  const [credEmail, setCredEmail] = useState("");
  const [savingCreds, setSavingCreds] = useState(false);
  // The zone on screen right now. A response for a zone the operator has since
  // left must not be written into the page: its transfer addresses would sit in
  // the form of the zone now shown, and Save would put them on that zone.
  const activeZoneId = useRef<string | null>(null);
  const [records, setRecords] = useState<DnsRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingRecords, setLoadingRecords] = useState(false);
  const [message, setMessage] = useState({ text: "", type: "" });
  const [zoneCounts, setZoneCounts] = useState<Record<string, number>>({});

  // Add zone form
  const [showAddZone, setShowAddZone] = useState(false);
  const [zoneProvider, setZoneProvider] = useState<"cloudflare" | "powerdns">("cloudflare");
  const [zoneDomain, setZoneDomain] = useState("");
  const [zoneId, setZoneId] = useState("");
  const [zoneToken, setZoneToken] = useState("");
  const [zoneEmail, setZoneEmail] = useState("");
  const [authMethod, setAuthMethod] = useState<"token" | "key">("token");
  const [savingZone, setSavingZone] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState<{ type: string; data: DnsRecord | DnsZone | null; label: string } | null>(null);

  // Add/edit record form
  const [showRecordForm, setShowRecordForm] = useState(false);
  const [editingRecord, setEditingRecord] = useState<DnsRecord | null>(null);
  const [recType, setRecType] = useState("A");
  const [recName, setRecName] = useState("");
  const [recContent, setRecContent] = useState("");
  const [recTtl, setRecTtl] = useState("1");
  const [recProxied, setRecProxied] = useState(false);
  const [recPriority, setRecPriority] = useState("10");
  const [savingRecord, setSavingRecord] = useState(false);

  // Search/filter
  const [recordSearch, setRecordSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("");

  // Import/Export
  const [showImport, setShowImport] = useState(false);
  const [importText, setImportText] = useState("");
  const [importing, setImporting] = useState(false);

  // Propagation checker
  const [propagation, setPropagation] = useState<PropagationResult | null>(null);
  const [checkingProp, setCheckingProp] = useState<string | null>(null);

  // Zone templates
  const [showTemplates, setShowTemplates] = useState(false);

  // Custom TTL
  const [customTtl, setCustomTtl] = useState("");

  // Health Check (Feature #6)
  const [healthCheck, setHealthCheck] = useState<HealthCheckResult | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);

  // DNSSEC Status & Management (Feature #7)
  const [dnssec, setDnssec] = useState<DnssecStatus | null>(null);
  const [showDnssec, setShowDnssec] = useState(false);
  const [updatingDnssec, setUpdatingDnssec] = useState(false);
  const [copiedValue, setCopiedValue] = useState("");

  // Bulk Record Management (Feature #8)
  const [selectedRecords, setSelectedRecords] = useState<Set<string>>(new Set());
  const [bulkDeleting, setBulkDeleting] = useState(false);

  // Changelog (Feature #9)
  const [changelog, setChangelog] = useState<ChangelogData | null>(null);
  const [showChangelog, setShowChangelog] = useState(false);
  const [loadingChangelog, setLoadingChangelog] = useState(false);

  // DNS Analytics (Feature #11)
  const [analytics, setAnalytics] = useState<AnalyticsData | null>(null);
  const [loadingAnalytics, setLoadingAnalytics] = useState(false);

  // Cloudflare Zone Settings
  const [cfSettings, setCfSettings] = useState<Record<string, string> | null>(null);
  const [loadingCfSettings, setLoadingCfSettings] = useState(false);
  const [cfSettingUpdating, setCfSettingUpdating] = useState<string | null>(null);
  const [cfCachePurging, setCfCachePurging] = useState(false);
  const [cfMsg, setCfMsg] = useState("");

  // PowerDNS Zone Transfers (AXFR / Secondary NS)
  const [showTransfers, setShowTransfers] = useState(false);
  const [loadingTransfers, setLoadingTransfers] = useState(false);
  const [savingTransfers, setSavingTransfers] = useState(false);
  const [notifyingSecondaries, setNotifyingSecondaries] = useState(false);
  const [axfrText, setAxfrText] = useState("");
  const [notifyText, setNotifyText] = useState("");

  const isOwnedByMe = (zone: DnsZone | null) =>
    !zone || !zone.user_id || !user?.id || zone.user_id === user.id;

  const clearZoneDrafts = (provider?: string) => {
    setShowRecordForm(false);
    setEditingRecord(null);
    setRecType("A");
    setRecName("");
    setRecContent("");
    setRecTtl(provider === "powerdns" ? "3600" : "1");
    setRecProxied(false);
    setRecPriority("10");
    setCustomTtl("");
    setShowZoneTransfer(false);
    setTransferEmail("");
    setTransferToken("");
    setShowCredentialsForm(false);
    setCredToken("");
    setCredEmail("");
    setShowImport(false);
    setImportText("");
    setShowTemplates(false);
    setPropagation(null);
    setCheckingProp(null);
  };

  const loadZones = async (showAll = allUserZones, preserveSelection = true) => {
    try {
      const endpoint = isAdmin && showAll ? "/admin/dns/zones" : "/dns/zones";
      const data = await api.get<DnsZone[]>(endpoint);
      setZones(data);
      if (preserveSelection && selectedZone) {
        const refreshed = data.find((z) => z.id === selectedZone.id) || null;
        if (refreshed) {
          if (
            refreshed.user_id !== selectedZone.user_id ||
            activeZoneId.current !== refreshed.id
          ) {
            selectZone(refreshed);
          } else {
            setSelectedZone(refreshed);
          }
        } else if (data.length > 0) {
          selectZone(data[0]);
        } else {
          activeZoneId.current = null;
          clearZoneDrafts();
          setSelectedZone(null);
          setRecords([]);
        }
      } else if (data.length > 0) {
        selectZone(data[0]);
      } else {
        activeZoneId.current = null;
        clearZoneDrafts();
        setSelectedZone(null);
        setRecords([]);
      }
    } catch (e) {
      // Surface the failure instead of silently showing the empty "add a zone" state.
      setMessage({ text: e instanceof Error ? e.message : "Failed to load DNS zones", type: "error" });
    } finally {
      setLoading(false);
    }
  };

  const selectZone = async (zone: DnsZone) => {
    activeZoneId.current = zone.id;
    clearZoneDrafts(zone.provider);
    setSelectedZone(zone);
    setSelectedRecords(new Set());
    setHealthCheck(null);
    setShowChangelog(false);
    setShowTransfers(false);
    setAxfrText("");
    setNotifyText("");
    setDnssec(null);
    setShowDnssec(false);
    setAnalytics(null);
    setCfSettings(null);
    setCfMsg("");
    // When an admin views another user's zone via "All user zones", zone records
    // and credentials remain strictly owner-scoped; only ownership + transfer
    // controls are shown.
    if (zone.user_id && user?.id && zone.user_id !== user.id) {
      setLoadingRecords(false);
      setRecords([]);
      return;
    }
    setLoadingRecords(true);
    try {
      const data = await api.get<{ records: DnsRecord[] }>(`/dns/zones/${zone.id}/records`);
      const recs = data.records || [];
      setZoneCounts(prev => ({ ...prev, [zone.id]: recs.length }));
      if (activeZoneId.current === zone.id) setRecords(recs);
    } catch (e) {
      if (activeZoneId.current === zone.id) {
        setMessage({ text: e instanceof Error ? e.message : "Failed to load records", type: "error" });
        setRecords([]);
      }
    } finally {
      if (activeZoneId.current === zone.id) setLoadingRecords(false);
    }
    // Load DNSSEC for both Cloudflare and PowerDNS; analytics/settings for Cloudflare
    if (zone.provider === "cloudflare" || zone.provider === "powerdns") {
      loadDnssec(zone.id);
    }
    if (zone.provider === "cloudflare") {
      loadAnalytics(zone.id);
      loadCfSettings(zone.id);
    }
  };

  useEffect(() => {
    loadZones(allUserZones);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [allUserZones, isAdmin]);

  useEffect(() => {
    api.get<{ cloudflare: boolean; powerdns: boolean }>("/dns/providers")
      .then(setProviders)
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!isAdmin) return;
    api.get<{ id: string; email: string; role: string }[]>("/users")
      .then((rows) => setTransferTargets(rows.filter((u) => u.role !== "suspended")))
      .catch(() => setTransferTargets([]));
  }, [isAdmin]);

  const handleTransferZone = async () => {
    if (!selectedZone || !transferEmail) return;
    setTransferringZone(true);
    setMessage({ text: "", type: "" });
    try {
      const body: Record<string, unknown> = { email: transferEmail };
      if (selectedZone.provider === "cloudflare" && transferToken.trim()) {
        body.cf_api_token = transferToken.trim();
      }
      await api.post(`/dns/zones/${selectedZone.id}/transfer`, body);
      setShowZoneTransfer(false);
      setTransferEmail("");
      setTransferToken("");
      setMessage({ text: `Transferred ${selectedZone.domain} to ${transferEmail}`, type: "success" });
      activeZoneId.current = null;
      setSelectedZone(null);
      setRecords([]);
      await loadZones(allUserZones, false);
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Transfer failed", type: "error" });
    } finally {
      setTransferringZone(false);
    }
  };

  const handleUpdateCredentials = async () => {
    if (!selectedZone || !credToken.trim()) return;
    setSavingCreds(true);
    setMessage({ text: "", type: "" });
    try {
      await api.put(`/dns/zones/${selectedZone.id}/credentials`, {
        cf_api_token: credToken.trim(),
        cf_api_email: credEmail.trim() || undefined,
      });
      setShowCredentialsForm(false);
      setCredToken("");
      setCredEmail("");
      setMessage({ text: "Cloudflare credentials updated", type: "success" });
      selectZone(selectedZone);
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to update credentials", type: "error" });
    } finally {
      setSavingCreds(false);
    }
  };

  const handleAddZone = async () => {
    setSavingZone(true);
    setMessage({ text: "", type: "" });
    try {
      const body: Record<string, unknown> = {
        domain: zoneDomain,
        provider: zoneProvider,
      };
      if (zoneProvider === "cloudflare") {
        body.cf_zone_id = zoneId;
        body.cf_api_token = zoneToken;
        if (authMethod === "key" && zoneEmail) {
          body.cf_api_email = zoneEmail;
        }
      }
      const zone = await api.post<DnsZone>("/dns/zones", body);
      setShowAddZone(false);
      setZoneDomain("");
      setZoneId("");
      setZoneToken("");
      setZoneEmail("");
      await loadZones();
      selectZone(zone);
      setMessage({ text: "Zone added successfully", type: "success" });
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Failed to add zone", type: "error" });
    } finally {
      setSavingZone(false);
    }
  };

  const handleDeleteZone = (zone: DnsZone) => {
    const msg = zone.provider === "powerdns"
      ? `Remove "${zone.domain}"? This will also delete the zone from PowerDNS.`
      : `Remove "${zone.domain}" from DNS management? This won't delete your Cloudflare zone.`;
    setPendingConfirm({ type: "delete-zone", data: zone, label: msg });
  };

  const openRecordForm = (record?: DnsRecord) => {
    if (record) {
      setEditingRecord(record);
      setRecType(record.type);
      setRecName(record.name);
      setRecContent(record.content);
      setRecTtl(String(record.ttl));
      setRecProxied(record.proxied || false);
      setRecPriority(String(record.priority || 10));
    } else {
      setEditingRecord(null);
      setRecType("A");
      setRecName("");
      setRecContent("");
      setRecTtl(selectedZone?.provider === "powerdns" ? "3600" : "1");
      setRecProxied(false);
      setRecPriority("10");
    }
    setShowRecordForm(true);
  };

  const handleSaveRecord = async () => {
    if (!selectedZone || !isOwnedByMe(selectedZone)) return;
    const targetZone = selectedZone;
    setSavingRecord(true);
    setMessage({ text: "", type: "" });

    const ttlValue = recTtl === "custom" ? (parseInt(customTtl) || 3600) : (parseInt(recTtl) || (targetZone.provider === "powerdns" ? 3600 : 1));
    const body: Record<string, unknown> = {
      type: recType,
      name: recName,
      content: recContent,
      ttl: ttlValue,
    };

    if (targetZone.provider === "cloudflare" && ["A", "AAAA", "CNAME"].includes(recType)) {
      body.proxied = recProxied;
    }
    if (recType === "MX") {
      body.priority = parseInt(recPriority) || 10;
    }

    try {
      if (editingRecord) {
        await api.put(`/dns/zones/${targetZone.id}/records/${editingRecord.id}`, body);
        setMessage({ text: "Record updated", type: "success" });
      } else {
        await api.post(`/dns/zones/${targetZone.id}/records`, body);
        setMessage({ text: "Record created", type: "success" });
      }
      if (activeZoneId.current === targetZone.id) {
        setShowRecordForm(false);
        selectZone(targetZone);
      }
    } catch (e) {
      setMessage({ text: e instanceof Error ? e.message : "Save failed", type: "error" });
    } finally {
      setSavingRecord(false);
    }
  };

  const handleDeleteRecord = (record: DnsRecord) => {
    if (!selectedZone) return;
    setPendingConfirm({ type: "delete-record", data: record, label: `Delete ${record.type} record for ${record.name}?` });
  };

  const executeConfirm = async () => {
    if (!pendingConfirm) return;
    const { type, data } = pendingConfirm;
    setPendingConfirm(null);
    if (type === "delete-zone" && data) {
      try {
        await api.delete(`/dns/zones/${data.id}`);
        if (selectedZone?.id === data.id) { activeZoneId.current = null; setSelectedZone(null); setRecords([]); }
        loadZones();
      } catch (e) { setMessage({ text: e instanceof Error ? e.message : "Delete failed", type: "error" }); }
    } else if (type === "delete-record" && selectedZone && data) {
      try {
        await api.delete(`/dns/zones/${selectedZone.id}/records/${data.id}`);
        selectZone(selectedZone);
        setMessage({ text: "Record deleted", type: "success" });
      } catch (e) { setMessage({ text: e instanceof Error ? e.message : "Delete failed", type: "error" }); }
    } else if (type === "bulk-delete" && selectedZone) {
      setBulkDeleting(true);
      let deleted = 0;
      let firstError = "";
      for (const recordId of selectedRecords) {
        try { await api.delete(`/dns/zones/${selectedZone.id}/records/${recordId}`); deleted++; }
        catch (e) { if (!firstError) firstError = e instanceof Error ? e.message : "Delete failed"; }
      }
      // A per-record catch that swallows leaves a green "Deleted N records"
      // standing over records that are still there. Report the shortfall.
      setMessage(deleted < selectedRecords.size
        ? { text: `Deleted ${deleted} of ${selectedRecords.size} records — ${firstError}`, type: "error" }
        : { text: `Deleted ${deleted} records`, type: "success" });
      setSelectedRecords(new Set());
      setBulkDeleting(false);
      selectZone(selectedZone);
    } else if (type === "purge-everything") {
      purgeCfCache();
    } else if (type === "disable-dnssec") {
      setDnssecEnabled(false);
    }
  };

  // ── Export zone file ──────────────────────────────────────────────────
  const handleExport = () => {
    if (!selectedZone || records.length === 0) return;
    let output = `; Zone file for ${selectedZone.domain}\n; Exported from DockPanel\n\n$ORIGIN ${selectedZone.domain}.\n$TTL 3600\n\n`;
    records.forEach(r => {
      const escapedDomain = selectedZone.domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const shortName = r.name.replace(new RegExp(`\\.?${escapedDomain}\\.?$`), '') || '@';
      const pri = r.priority != null ? `\t${r.priority}` : '';
      output += `${shortName}\t${r.ttl}\tIN\t${r.type}${pri}\t${r.content}\n`;
    });
    const blob = new Blob([output], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `${selectedZone.domain}.zone`; a.click();
    URL.revokeObjectURL(url);
  };

  // ── Import zone file ──────────────────────────────────────────────────
  const handleImport = async () => {
    if (!selectedZone || !importText.trim()) return;
    setImporting(true);
    const validTypes = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA'];
    let created = 0;
    const errors: string[] = [];

    for (const line of importText.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('$')) continue;
      const parts = trimmed.split(/\s+/);
      if (parts.length < 3) continue;

      let name = parts[0], ttl = 3600, rtype = '', contentIdx = 0;
      for (let i = 0; i < parts.length; i++) {
        if (validTypes.includes(parts[i])) { rtype = parts[i]; contentIdx = i + 1; break; }
        if (parts[i] === 'IN') continue;
        if (i > 0 && /^\d+$/.test(parts[i])) ttl = parseInt(parts[i]);
      }
      if (!rtype || contentIdx >= parts.length) continue;

      const fullName = name === '@' ? selectedZone.domain : name.endsWith('.') ? name.slice(0, -1) : `${name}.${selectedZone.domain}`;
      let content = parts.slice(contentIdx).join(' ');
      let priority: number | undefined;

      if (rtype === 'MX' && contentIdx + 1 < parts.length && /^\d+$/.test(parts[contentIdx])) {
        priority = parseInt(parts[contentIdx]);
        content = parts.slice(contentIdx + 1).join(' ');
      }

      try {
        const body: Record<string, unknown> = { type: rtype, name: fullName, content, ttl };
        if (priority !== undefined) body.priority = priority;
        await api.post(`/dns/zones/${selectedZone.id}/records`, body);
        created++;
      } catch (e) { errors.push(`${fullName}: ${e instanceof Error ? e.message : 'failed'}`); }
    }

    setMessage({ text: `Imported ${created} record${created !== 1 ? 's' : ''}${errors.length ? `. ${errors.length} error${errors.length !== 1 ? 's' : ''}` : ''}`, type: errors.length ? 'error' : 'success' });
    setImporting(false); setShowImport(false); setImportText('');
    selectZone(selectedZone);
  };

  // ── Propagation checker ────────────────────────────────────────────────
  const checkPropagation = async (name: string, type: string) => {
    setCheckingProp(name);
    try {
      const data = await api.post<PropagationResult>('/dns/propagation', { name, type });
      setPropagation(data);
    } catch {
      setMessage({ text: 'Propagation check failed', type: 'error' });
    } finally { setCheckingProp(null); }
  };

  // ── Zone templates ─────────────────────────────────────────────────────
  const applyTemplate = async (template: string) => {
    if (!selectedZone) return;
    const domain = selectedZone.domain;
    // Do NOT derive the A-record target from the admin's browser: api.ipify.org returns
    // the operator's client/VPN IP, not the server's. Use a clear placeholder the
    // operator must replace with the real server IP.
    const serverIp = '';

    const templates: Record<string, Record<string, unknown>[]> = {
      website: [
        { type: 'A', name: domain, content: serverIp || '1.2.3.4', ttl: 3600 },
        { type: 'CNAME', name: `www.${domain}`, content: domain, ttl: 3600 },
      ],
      email: [
        { type: 'MX', name: domain, content: `mail.${domain}`, ttl: 3600, priority: 10 },
        { type: 'TXT', name: domain, content: 'v=spf1 mx ~all', ttl: 3600 },
        { type: 'TXT', name: `_dmarc.${domain}`, content: `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`, ttl: 3600 },
      ],
      full: [
        { type: 'A', name: domain, content: serverIp || '1.2.3.4', ttl: 3600 },
        { type: 'CNAME', name: `www.${domain}`, content: domain, ttl: 3600 },
        { type: 'MX', name: domain, content: `mail.${domain}`, ttl: 3600, priority: 10 },
        { type: 'TXT', name: domain, content: 'v=spf1 mx ~all', ttl: 3600 },
        { type: 'TXT', name: `_dmarc.${domain}`, content: `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`, ttl: 3600 },
      ],
    };

    const recs = templates[template] || [];
    let created = 0;
    let firstError = "";
    for (const r of recs) {
      try { await api.post(`/dns/zones/${selectedZone.id}/records`, r); created++; }
      catch (e) { if (!firstError) firstError = e instanceof Error ? e.message : "Create failed"; }
    }
    // Same shape as the bulk delete above: without this, a template that
    // created nothing at all still reported success.
    setMessage(created < recs.length
      ? { text: `Created ${created} of ${recs.length} records — ${firstError}`, type: 'error' }
      : { text: `Created ${created} record${created !== 1 ? 's' : ''} from template`, type: 'success' });
    setShowTemplates(false);
    selectZone(selectedZone);
  };

  // ── Health Check (Feature #6) ──────────────────────────────────────────
  const runHealthCheck = async () => {
    if (!selectedZone) return;
    setCheckingHealth(true);
    setHealthCheck(null);
    try {
      const data = await api.post<HealthCheckResult>("/dns/health-check", { domain: selectedZone.domain });
      setHealthCheck(data);
    } catch {
      setMessage({ text: "Health check failed", type: "error" });
    } finally {
      setCheckingHealth(false);
    }
  };

  // ── DNSSEC Status & Management (Feature #7) ──────────────────────────
  const loadDnssec = async (zoneId: string) => {
    try {
      const data = await api.get<DnssecStatus>(`/dns/zones/${zoneId}/dnssec`);
      if (activeZoneId.current === zoneId) setDnssec(data);
    } catch {
      if (activeZoneId.current === zoneId) setDnssec(null);
    }
  };

  const setDnssecEnabled = async (enabled: boolean) => {
    if (!selectedZone) return;
    setUpdatingDnssec(true);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.put<DnssecStatus>(`/dns/zones/${selectedZone.id}/dnssec`, { enabled });
      setDnssec(data);
      setShowDnssec(true);
      setMessage({
        text: enabled
          ? "DNSSEC enabled. Add the DS or DNSKEY record below at your domain registrar."
          : "DNSSEC disabled and keys removed.",
        type: "success",
      });
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to update DNSSEC",
        type: "error",
      });
    } finally {
      setUpdatingDnssec(false);
    }
  };

  const copyDnssecText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedValue(key);
      window.setTimeout(() => setCopiedValue(prev => (prev === key ? "" : prev)), 2000);
    } catch {
      setMessage({ text: "Failed to copy to clipboard", type: "error" });
    }
  };

  // ── Changelog (Feature #9) ───────────────────────────────────────────
  const loadChangelog = async () => {
    if (!selectedZone) return;
    setLoadingChangelog(true);
    try {
      const data = await api.get<ChangelogData>(`/dns/zones/${selectedZone.id}/changelog`);
      setChangelog(data);
      setShowChangelog(true);
    } catch {
      setMessage({ text: "Failed to load changelog", type: "error" });
    } finally {
      setLoadingChangelog(false);
    }
  };

  // ── PowerDNS Zone Transfers (AXFR / Secondary NS) ────────────────────
  const parseEntryLines = (raw: string): string[] =>
    raw
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

  const loadTransfers = async () => {
    if (!selectedZone) return;
    if (showTransfers) {
      setShowTransfers(false);
      return;
    }
    const zoneId = selectedZone.id;
    setLoadingTransfers(true);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.get<{ allow_axfr_from: string[]; also_notify: string[] }>(
        `/dns/zones/${zoneId}/pdns/transfers`,
      );
      if (activeZoneId.current !== zoneId) return;
      setAxfrText((data.allow_axfr_from || []).join("\n"));
      setNotifyText((data.also_notify || []).join("\n"));
      setShowTransfers(true);
    } catch (e) {
      if (activeZoneId.current !== zoneId) return;
      setMessage({
        text: e instanceof Error ? e.message : "Failed to load zone transfer settings",
        type: "error",
      });
    } finally {
      setLoadingTransfers(false);
    }
  };

  const saveTransfers = async () => {
    if (!selectedZone) return;
    const zoneId = selectedZone.id;
    setSavingTransfers(true);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.put<{ allow_axfr_from: string[]; also_notify: string[] }>(
        `/dns/zones/${zoneId}/pdns/transfers`,
        {
          allow_axfr_from: parseEntryLines(axfrText),
          also_notify: parseEntryLines(notifyText),
        },
      );
      if (activeZoneId.current !== zoneId) return;
      setAxfrText((data.allow_axfr_from || []).join("\n"));
      setNotifyText((data.also_notify || []).join("\n"));
      setMessage({ text: "Zone transfer settings saved", type: "success" });
    } catch (e) {
      if (activeZoneId.current !== zoneId) return;
      setMessage({
        text: e instanceof Error ? e.message : "Failed to save zone transfer settings",
        type: "error",
      });
    } finally {
      setSavingTransfers(false);
    }
  };

  const triggerNotify = async () => {
    if (!selectedZone) return;
    setNotifyingSecondaries(true);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.post<{ result?: string }>(
        `/dns/zones/${selectedZone.id}/pdns/notify`,
        {},
      );
      setMessage({
        text: data.result || "DNS NOTIFY queued for secondary nameservers",
        type: "success",
      });
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to send DNS NOTIFY",
        type: "error",
      });
    } finally {
      setNotifyingSecondaries(false);
    }
  };

  // ── DNS Analytics (Feature #11) ──────────────────────────────────────
  const loadAnalytics = async (zoneId: string) => {
    setLoadingAnalytics(true);
    try {
      const data = await api.get<AnalyticsData>(`/dns/zones/${zoneId}/analytics`);
      setAnalytics(data);
    } catch {
      setAnalytics(null);
    } finally {
      setLoadingAnalytics(false);
    }
  };

  // ── Cloudflare Zone Settings ───────────────────────────────────────────
  const loadCfSettings = async (zoneId: string) => {
    setLoadingCfSettings(true);
    setCfSettings(null);
    try {
      const data = await api.get<{ supported: boolean; settings?: Record<string, string> }>(`/dns/zones/${zoneId}/cf/settings`);
      if (data.supported) setCfSettings(data.settings || {});
    } catch {
      setCfSettings(null);
    } finally {
      setLoadingCfSettings(false);
    }
  };

  const updateCfSetting = async (setting: string, value: string) => {
    if (!selectedZone) return;
    setCfSettingUpdating(setting);
    setCfMsg("");
    try {
      await api.put(`/dns/zones/${selectedZone.id}/cf/settings`, { setting, value });
      setCfSettings(prev => prev ? { ...prev, [setting]: value } : prev);
      setCfMsg(`${setting} updated`);
    } catch (e) {
      setCfMsg(e instanceof Error ? e.message : "Update failed");
    } finally {
      setCfSettingUpdating(null);
    }
  };

  const purgeCfCache = async (files?: string[]) => {
    if (!selectedZone) return;
    setCfCachePurging(true);
    setCfMsg("");
    try {
      const body = files ? { files } : {};
      await api.post(`/dns/zones/${selectedZone.id}/cf/cache/purge`, body);
      setCfMsg(files ? `${files.length} URL(s) purged` : "Entire cache purged");
    } catch (e) {
      setCfMsg(e instanceof Error ? e.message : "Purge failed");
    } finally {
      setCfCachePurging(false);
    }
  };

  // ── Filtered records ───────────────────────────────────────────────────
  const filteredRecords = records.filter(r => {
    if (recordSearch && !r.name.toLowerCase().includes(recordSearch.toLowerCase()) && !r.content.toLowerCase().includes(recordSearch.toLowerCase())) return false;
    if (typeFilter && r.type !== typeFilter) return false;
    return true;
  });

  const ttlLabel = (ttl: number) => {
    if (ttl === 1) return "Auto";
    if (ttl < 60) return `${ttl}s`;
    if (ttl < 3600) return `${Math.round(ttl / 60)}m`;
    if (ttl < 86400) return `${Math.round(ttl / 3600)}h`;
    return `${Math.round(ttl / 86400)}d`;
  };

  const typeColor: Record<string, string> = {
    A: "bg-accent-500/15 text-accent-400",
    AAAA: "bg-rust-500/15 text-rust-400",
    CNAME: "bg-rust-500/15 text-rust-400",
    MX: "bg-warn-500/15 text-warn-400",
    TXT: "bg-dark-700 text-dark-100",
    NS: "bg-accent-600/15 text-accent-400",
    SRV: "bg-accent-500/10 text-accent-400",
    CAA: "bg-danger-500/15 text-danger-400",
  };

  const providerBadge = (provider: string) => {
    if (provider === "powerdns") {
      return <span className="ml-2 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider bg-accent-500/15 text-accent-400 border border-accent-500/20">PDNS</span>;
    }
    return <span className="ml-2 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider bg-warn-500/15 text-warn-400 border border-warn-500/20">CF</span>;
  };

  const isCloudflare = selectedZone?.provider !== "powerdns";

  if (loading) {
    return (
      <div className="p-6 lg:p-8">
        <h1 className="text-sm font-medium text-dark-300 uppercase font-mono tracking-widest mb-6">DNS Management</h1>
        <div className="bg-dark-800 rounded-lg border border-dark-500 p-6 animate-pulse">
          <div className="h-6 bg-dark-700 rounded w-48 mb-4" />
          <div className="h-4 bg-dark-700 rounded w-32" />
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-header-title">DNS Management</h1>
          <p className="page-header-subtitle">Manage DNS records via Cloudflare or PowerDNS</p>
        </div>
        <div className="flex items-center gap-2">
          {!isClient && (showAddZone ? (
            <button
              onClick={() => setShowAddZone(false)}
              className="px-4 py-2 text-dark-300 border border-dark-600 rounded-lg text-sm font-medium hover:text-dark-100 hover:border-dark-400 transition-colors"
            >
              Cancel
            </button>
          ) : (
            <button
              onClick={() => setShowAddZone(true)}
              className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 transition-colors"
            >
              Add Zone
            </button>
          ))}
        </div>
      </div>

      <div className="p-6 lg:p-8">

      {message.text && (
        <div className={`mb-4 px-4 py-3 rounded-lg text-sm border ${
          message.type === "success"
            ? "bg-rust-500/10 text-rust-400 border-rust-500/20"
            : "bg-danger-500/10 text-danger-400 border-danger-500/20"
        }`}>
          {message.text}
        </div>
      )}

      {/* Issue #120: portalled prompt — triggers (delete zone/record, bulk delete, purge cache) sit far below this point. */}
      {pendingConfirm && (
        <ConfirmDialog
          label={pendingConfirm.label}
          tone="danger"
          onConfirm={executeConfirm}
          onCancel={() => setPendingConfirm(null)}
        />
      )}

      {/* Add Zone Form */}
      {showAddZone && (
        <div className="bg-dark-800 rounded-lg border border-dark-500 p-5 mb-6 space-y-4">
          {/* Provider selector */}
          <div>
            <label className="block text-xs font-medium text-dark-100 mb-2">DNS Provider</label>
            <div className="flex gap-3">
              <button
                onClick={() => setZoneProvider("cloudflare")}
                className={`flex-1 px-4 py-3 border text-sm font-medium transition-colors text-left ${
                  zoneProvider === "cloudflare"
                    ? "border-warn-500/50 bg-warn-500/5 text-warn-400"
                    : "border-dark-500 bg-dark-900 text-dark-200 hover:border-dark-400"
                }`}
              >
                <span className="block font-bold">Cloudflare</span>
                <span className="block text-xs text-dark-300 mt-0.5">Proxy to Cloudflare DNS API</span>
              </button>
              <button
                onClick={() => setZoneProvider("powerdns")}
                className={`flex-1 px-4 py-3 border text-sm font-medium transition-colors text-left ${
                  zoneProvider === "powerdns"
                    ? "border-accent-500/50 bg-accent-500/5 text-accent-400"
                    : "border-dark-500 bg-dark-900 text-dark-200 hover:border-dark-400"
                }`}
              >
                <span className="block font-bold">PowerDNS</span>
                <span className="block text-xs text-dark-300 mt-0.5">Self-hosted authoritative DNS</span>
              </button>
              <div className="flex-1 px-4 py-3 border cursor-not-allowed opacity-60 border-dark-500 bg-dark-900">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium text-dark-100">AWS Route53</span>
                  <span className="px-1.5 py-0.5 bg-dark-700 text-dark-300 rounded text-[10px] font-medium">Coming Soon</span>
                </div>
                <p className="text-xs text-dark-300 mt-0.5">Amazon Route53 DNS management</p>
              </div>
            </div>
          </div>

          {zoneProvider === "cloudflare" ? (
            <>
              <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Connect Cloudflare Zone</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-dark-100 mb-1">Domain</label>
                  <input type="text" value={zoneDomain} onChange={(e) => setZoneDomain(e.target.value)} placeholder="example.com" className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none" />
                  <p className="text-[11px] text-dark-300 mt-1">Your domain name, e.g., example.com</p>
                </div>
                <div>
                  <label className="block text-xs font-medium text-dark-100 mb-1">Cloudflare Zone ID</label>
                  <input type="text" value={zoneId} onChange={(e) => setZoneId(e.target.value)} placeholder="abc123..." className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none font-mono" />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-dark-100 mb-2">Authentication Method</label>
                <div className="flex gap-4">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input type="radio" name="authMethod" checked={authMethod === "token"} onChange={() => setAuthMethod("token")} className="w-4 h-4 text-rust-500 border-dark-500 focus:ring-accent-500" />
                    <span className="text-sm text-dark-100">API Token</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input type="radio" name="authMethod" checked={authMethod === "key"} onChange={() => setAuthMethod("key")} className="w-4 h-4 text-rust-500 border-dark-500 focus:ring-accent-500" />
                    <span className="text-sm text-dark-100">Global API Key</span>
                  </label>
                </div>
              </div>
              <div className={`grid grid-cols-1 ${authMethod === "key" ? "md:grid-cols-2" : ""} gap-4`}>
                {authMethod === "key" && (
                  <div>
                    <label className="block text-xs font-medium text-dark-100 mb-1">Cloudflare Email</label>
                    <input type="email" value={zoneEmail} onChange={(e) => setZoneEmail(e.target.value)} placeholder="you@example.com" className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none" />
                  </div>
                )}
                <div>
                  <label className="block text-xs font-medium text-dark-100 mb-1">{authMethod === "token" ? "API Token" : "Global API Key"}</label>
                  <input type="password" value={zoneToken} onChange={(e) => setZoneToken(e.target.value)} placeholder={authMethod === "token" ? "Scoped token with DNS edit permission" : "Global API Key from CF dashboard"} className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none" />
                </div>
              </div>
              <p className="text-xs text-dark-300">
                {authMethod === "token"
                  ? "Create an API token at Cloudflare Dashboard \u2192 My Profile \u2192 API Tokens \u2192 Create Token \u2192 \"Edit zone DNS\" template."
                  : "Find your Global API Key at Cloudflare Dashboard \u2192 My Profile \u2192 API Tokens \u2192 Global API Key \u2192 View."}
              </p>
              <div className="flex justify-end">
                <button
                  onClick={handleAddZone}
                  disabled={savingZone || !zoneDomain || !zoneId || !zoneToken || (authMethod === "key" && !zoneEmail)}
                  className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50 flex items-center gap-2"
                >
                  {savingZone && (
                    <svg className="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                    </svg>
                  )}
                  {savingZone ? "Verifying..." : "Connect Zone"}
                </button>
              </div>
            </>
          ) : (
            <>
              <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Create PowerDNS Zone</h3>
              <div>
                <label className="block text-xs font-medium text-dark-100 mb-1">Domain</label>
                <input type="text" value={zoneDomain} onChange={(e) => setZoneDomain(e.target.value)} placeholder="example.com" className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none" />
                <p className="text-[11px] text-dark-300 mt-1">Your domain name, e.g., example.com</p>
              </div>
              <div className="flex items-start gap-2 bg-accent-500/5 border border-accent-500/20 px-3 py-2.5">
                <svg className="w-4 h-4 text-accent-400 shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M11.25 11.25l.041-.02a.75.75 0 011.063.852l-.708 2.836a.75.75 0 001.063.853l.041-.021M21 12a9 9 0 11-18 0 9 9 0 0118 0zm-9-3.75h.008v.008H12V8.25z" />
                </svg>
                <p className="text-xs text-dark-200">
                  {providers.powerdns ? (
                    "Creates an authoritative zone on this server's PowerDNS nameserver."
                  ) : isAdmin ? (
                    <>
                      PowerDNS must be installed and its API URL + key configured in{" "}
                      <Link to="/settings?tab=services" className="text-accent-400 hover:text-accent-300 underline underline-offset-2">Settings</Link>{" "}
                      before creating zones. See the setup guide there for installation steps.
                    </>
                  ) : (
                    "PowerDNS is not configured on this server yet. Ask an administrator to enable it, or use Cloudflare instead."
                  )}
                </p>
              </div>
              <div className="flex justify-end">
                <button
                  onClick={handleAddZone}
                  disabled={savingZone || !zoneDomain || (!isAdmin && !providers.powerdns)}
                  className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50 flex items-center gap-2"
                >
                  {savingZone && (
                    <svg className="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                    </svg>
                  )}
                  {savingZone ? "Creating..." : "Create Zone"}
                </button>
              </div>
            </>
          )}
        </div>
      )}

      <div className="flex flex-col md:flex-row gap-6">
        {/* Zone List (sidebar) */}
        {(zones.length > 0 || (isAdmin && allUserZones)) && (
          <div className="md:w-60 shrink-0">
            <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-hidden">
              <div className="px-4 py-3 border-b border-dark-600 flex items-center justify-between gap-2">
                <h3 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">Zones</h3>
                {isAdmin && (
                  <label className="flex items-center gap-1.5 text-[11px] text-dark-300 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={allUserZones}
                      onChange={(e) => setAllUserZones(e.target.checked)}
                      className="w-3.5 h-3.5 rounded border-dark-500 bg-dark-900 text-rust-500 focus:ring-accent-500"
                    />
                    <span>All users</span>
                  </label>
                )}
              </div>
              <div className="divide-y divide-dark-600">
                {zones.map((z) => (
                  <div
                    key={z.id}
                    className={`px-4 py-3 cursor-pointer hover:bg-dark-800 flex items-center justify-between transition-colors ${
                      selectedZone?.id === z.id ? "bg-rust-500/10 border-l-2 border-rust-500" : ""
                    }`}
                    onClick={() => selectZone(z)}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center">
                        <span className="text-sm font-medium text-dark-50 truncate font-mono">{z.domain}</span>
                        {providerBadge(z.provider)}
                      </div>
                      {allUserZones && z.owner_email && (
                        <span className="text-[10px] text-dark-400 mt-0.5 block truncate">{z.owner_email}</span>
                      )}
                      {isOwnedByMe(z) && zoneCounts[z.id] !== undefined && (
                        <span className="text-[10px] text-dark-300 mt-0.5 block">{zoneCounts[z.id]} record{zoneCounts[z.id] !== 1 ? "s" : ""}</span>
                      )}
                    </div>
                    {isOwnedByMe(z) && (
                      <button
                        onClick={(e) => { e.stopPropagation(); handleDeleteZone(z); }}
                        className="text-dark-300 hover:text-danger-500 shrink-0 ml-2"
                        aria-label={`Remove ${z.domain}`}
                      >
                        <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                          <path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" />
                        </svg>
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Records Table */}
        <div className="flex-1 min-w-0">
          {!selectedZone ? (
            !showAddZone && (
              <div className="bg-dark-800 rounded-lg border border-dark-500 p-12 text-center space-y-3">
                <p className="text-dark-300">
                  {zones.length === 0
                    ? isClient
                      ? "No DNS zones assigned to this account yet. Ask an administrator to transfer a zone to you."
                      : "Add a zone to get started"
                    : "Select a zone"}
                </p>
                {isAdmin && !allUserZones && zones.length === 0 && (
                  <button
                    type="button"
                    onClick={() => setAllUserZones(true)}
                    className="px-3 py-1.5 text-xs text-dark-200 border border-dark-600 rounded-lg hover:text-dark-50 hover:border-dark-400 transition-colors"
                  >
                    Show all users&apos; zones
                  </button>
                )}
              </div>
            )
          ) : !isOwnedByMe(selectedZone) ? (
            <div className="bg-dark-800 rounded-lg border border-dark-500 p-6 space-y-4">
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-base sm:text-lg font-semibold text-dark-50 font-mono">{selectedZone.domain}</h2>
                    {providerBadge(selectedZone.provider)}
                  </div>
                  <p className="text-xs text-dark-300 mt-1">
                    Owned by <span className="font-mono text-dark-100">{selectedZone.owner_email}</span>. Zone records and stored credentials stay private to the zone owner.
                  </p>
                </div>
                {isAdmin && (
                  <button
                    type="button"
                    onClick={() => setShowZoneTransfer((v) => !v)}
                    className="px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 transition-colors"
                  >
                    {showZoneTransfer ? "Cancel" : "Transfer Zone"}
                  </button>
                )}
              </div>
              {isAdmin && showZoneTransfer && (
                <div className="pt-3 border-t border-dark-600 space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-dark-200 mb-1">Transfer to account</label>
                      <select
                        value={transferEmail}
                        onChange={(e) => setTransferEmail(e.target.value)}
                        className="w-full px-3 py-2 bg-dark-900 border border-dark-500 rounded-lg text-sm text-dark-100"
                      >
                        <option value="">-- Select an account --</option>
                        {transferTargets
                          .filter((u) => u.id !== selectedZone.user_id)
                          .map((u) => (
                            <option key={u.id} value={u.email}>
                              {u.email} ({u.role})
                            </option>
                          ))}
                      </select>
                    </div>
                    {isCloudflare && (
                      <div>
                        <label className="block text-xs font-medium text-dark-200 mb-1">Replacement Cloudflare API Token (optional)</label>
                        <input
                          type="password"
                          value={transferToken}
                          onChange={(e) => setTransferToken(e.target.value)}
                          placeholder="Leave blank to keep existing token"
                          className="w-full px-3 py-2 bg-dark-900 border border-dark-500 rounded-lg text-sm text-dark-100"
                        />
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={transferringZone || !transferEmail}
                    onClick={handleTransferZone}
                    className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50"
                  >
                    {transferringZone ? "Transferring..." : "Confirm Transfer"}
                  </button>
                </div>
              )}
            </div>
          ) : loadingRecords ? (
            <div className="bg-dark-800 rounded-lg border border-dark-500 p-6 animate-pulse">
              <div className="h-6 bg-dark-700 rounded w-48 mb-4" />
              {[...Array(5)].map((_, i) => <div key={i} className="h-10 bg-dark-700 rounded w-full mb-2" />)}
            </div>
          ) : (
            <div className="bg-dark-800 rounded-lg border border-dark-500">
              <div className="px-4 sm:px-5 py-4 border-b border-dark-600">
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h2 className="text-base sm:text-lg font-semibold text-dark-50 font-mono truncate">{selectedZone.domain}</h2>
                      {providerBadge(selectedZone.provider)}
                      {dnssec && dnssec.supported && (
                        <button
                          type="button"
                          onClick={() => setShowDnssec(v => !v)}
                          title="Inspect or manage DNSSEC records"
                          className={`px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider rounded cursor-pointer transition-colors ${
                            dnssec.active
                              ? "bg-rust-500/15 text-rust-400 border border-rust-500/20 hover:bg-rust-500/25"
                              : "bg-dark-700 text-dark-300 border border-dark-500 hover:text-dark-100"
                          }`}
                        >
                          {dnssec.active ? "DNSSEC" : "No DNSSEC"}
                        </button>
                      )}
                    </div>
                    <p className="text-xs text-dark-200">{records.length} record{records.length !== 1 ? "s" : ""}</p>
                  </div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <button
                      onClick={() => selectZone(selectedZone)}
                      className="px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border border-dark-600 rounded-lg text-xs font-medium transition-colors"
                    >
                      Refresh
                    </button>
                    <button onClick={handleExport} disabled={records.length === 0}
                      className="px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border border-dark-600 rounded-lg text-xs font-medium disabled:opacity-50 transition-colors">
                      Export
                    </button>
                    <button onClick={() => setShowImport(!showImport)}
                      className="px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border border-dark-600 rounded-lg text-xs font-medium transition-colors">
                      {showImport ? "Cancel Import" : "Import"}
                    </button>
                    <button onClick={() => setShowTemplates(!showTemplates)}
                      className="px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border border-dark-600 rounded-lg text-xs font-medium transition-colors">
                      Templates
                    </button>
                    {dnssec && dnssec.supported && (
                      <button
                        type="button"
                        onClick={() => setShowDnssec(v => !v)}
                        className={`px-3 py-1.5 border rounded-lg text-xs font-medium transition-colors ${
                          showDnssec
                            ? "bg-dark-600 text-dark-50 border-dark-400"
                            : "bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border-dark-600"
                        }`}
                      >
                        DNSSEC
                      </button>
                    )}
                    <button onClick={runHealthCheck} disabled={checkingHealth}
                      className="px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border border-dark-600 rounded-lg text-xs font-medium disabled:opacity-50 transition-colors">
                      {checkingHealth ? "Checking..." : "Health Check"}
                    </button>
                    {isAdmin && !isCloudflare && (
                      <button
                        type="button"
                        onClick={loadTransfers}
                        disabled={loadingTransfers}
                        className={`px-3 py-1.5 border rounded-lg text-xs font-medium disabled:opacity-50 transition-colors ${
                          showTransfers
                            ? "bg-dark-600 text-dark-50 border-dark-400"
                            : "bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border-dark-600"
                        }`}
                      >
                        {loadingTransfers ? "Loading..." : "Transfers"}
                      </button>
                    )}
                    {isCloudflare && (
                      <button
                        type="button"
                        onClick={() => { setShowCredentialsForm((v) => !v); setShowZoneTransfer(false); }}
                        className={`px-3 py-1.5 border rounded-lg text-xs font-medium transition-colors ${
                          showCredentialsForm
                            ? "bg-dark-600 text-dark-50 border-dark-400"
                            : "bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border-dark-600"
                        }`}
                      >
                        Token
                      </button>
                    )}
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => { setShowZoneTransfer((v) => !v); setShowCredentialsForm(false); }}
                        className={`px-3 py-1.5 border rounded-lg text-xs font-medium transition-colors ${
                          showZoneTransfer
                            ? "bg-dark-600 text-dark-50 border-dark-400"
                            : "bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border-dark-600"
                        }`}
                      >
                        Transfer
                      </button>
                    )}
                    <button onClick={loadChangelog} disabled={loadingChangelog}
                      className="px-3 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border border-dark-600 rounded-lg text-xs font-medium disabled:opacity-50 transition-colors">
                      {loadingChangelog ? "Loading..." : "Changelog"}
                    </button>
                    {selectedRecords.size > 0 && (
                      <button disabled={bulkDeleting} onClick={() => {
                        setPendingConfirm({ type: "bulk-delete", data: null, label: `Delete ${selectedRecords.size} selected records?` });
                      }} className="px-3 py-1.5 bg-danger-500/10 text-danger-400 rounded-lg text-xs font-medium hover:bg-danger-500/20 disabled:opacity-50">
                        {bulkDeleting ? "Deleting..." : `Delete ${selectedRecords.size} Selected`}
                      </button>
                    )}
                    <button
                      onClick={() => openRecordForm()}
                      className="px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 flex items-center gap-1"
                    >
                      <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M12 4.5v15m7.5-7.5h-15" /></svg>
                      <span className="hidden sm:inline">Add Record</span>
                      <span className="sm:hidden">Record</span>
                    </button>
                  </div>
                </div>
              </div>

              {/* Update Cloudflare Credentials */}
              {showCredentialsForm && isCloudflare && (
                <div className="px-5 py-4 bg-dark-900 border-b border-dark-500 space-y-3">
                  <div className="flex items-center justify-between">
                    <p className="text-xs font-medium text-dark-100">Rotate Cloudflare API Token</p>
                    <button type="button" onClick={() => setShowCredentialsForm(false)} className="text-xs text-dark-400 hover:text-dark-200">Cancel</button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-dark-200 mb-1">New API Token (or Global API Key)</label>
                      <input
                        type="password"
                        value={credToken}
                        onChange={(e) => setCredToken(e.target.value)}
                        placeholder="Cloudflare API token with Zone:DNS:Edit"
                        className="w-full px-3 py-1.5 bg-dark-800 border border-dark-500 rounded-md text-sm text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-dark-200 mb-1">Account Email (Global API Key only)</label>
                      <input
                        type="email"
                        value={credEmail}
                        onChange={(e) => setCredEmail(e.target.value)}
                        placeholder="Leave blank for scoped API token"
                        className="w-full px-3 py-1.5 bg-dark-800 border border-dark-500 rounded-md text-sm text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                      />
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={savingCreds || !credToken.trim()}
                    onClick={handleUpdateCredentials}
                    className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50"
                  >
                    {savingCreds ? "Verifying..." : "Save Credentials"}
                  </button>
                </div>
              )}

              {/* Transfer Zone Ownership (Admin) */}
              {isAdmin && showZoneTransfer && (
                <div className="px-5 py-4 bg-dark-900 border-b border-dark-500 space-y-3">
                  <div className="flex items-center justify-between">
                    <p className="text-xs font-medium text-dark-100">Transfer Zone Ownership</p>
                    <button type="button" onClick={() => setShowZoneTransfer(false)} className="text-xs text-dark-400 hover:text-dark-200">Cancel</button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-dark-200 mb-1">Transfer to account</label>
                      <select
                        value={transferEmail}
                        onChange={(e) => setTransferEmail(e.target.value)}
                        className="w-full px-3 py-1.5 bg-dark-800 border border-dark-500 rounded-md text-sm text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                      >
                        <option value="">-- Select an account --</option>
                        {transferTargets
                          .filter((u) => u.id !== selectedZone.user_id)
                          .map((u) => (
                            <option key={u.id} value={u.email}>
                              {u.email} ({u.role})
                            </option>
                          ))}
                      </select>
                    </div>
                    {isCloudflare && (
                      <div>
                        <label className="block text-xs font-medium text-dark-200 mb-1">Replacement Cloudflare API Token (optional)</label>
                        <input
                          type="password"
                          value={transferToken}
                          onChange={(e) => setTransferToken(e.target.value)}
                          placeholder="Leave blank to keep existing token"
                          className="w-full px-3 py-1.5 bg-dark-800 border border-dark-500 rounded-md text-sm text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                        />
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={transferringZone || !transferEmail}
                    onClick={handleTransferZone}
                    className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50"
                  >
                    {transferringZone ? "Transferring..." : "Confirm Transfer"}
                  </button>
                </div>
              )}

              {/* Record Form */}
              {showRecordForm && (
                <div className="px-5 py-4 bg-dark-900 border-b border-dark-500 space-y-3">
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-dark-200 mb-1">Type</label>
                      <select
                        value={recType}
                        onChange={(e) => setRecType(e.target.value)}
                        disabled={!!editingRecord}
                        className="w-full px-2 py-1.5 border border-dark-500 rounded-md text-sm bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none disabled:bg-dark-700"
                      >
                        {RECORD_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                      </select>
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-dark-200 mb-1">Name</label>
                      <input type="text" value={recName} onChange={(e) => setRecName(e.target.value)} placeholder="@" className="w-full px-2 py-1.5 border border-dark-500 rounded-md text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                      <p className="text-[10px] text-dark-300 mt-0.5">Subdomain or @ for root</p>
                    </div>
                    <div className="col-span-2 sm:col-span-1">
                      <label className="block text-xs font-medium text-dark-200 mb-1">Content</label>
                      <input type="text" value={recContent} onChange={(e) => setRecContent(e.target.value)} placeholder={recType === "A" ? "1.2.3.4" : recType === "CNAME" ? "target.com" : ""} className="w-full px-2 py-1.5 border border-dark-500 rounded-md text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                      <p className="text-[10px] text-dark-300 mt-0.5">IP address or target</p>
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-dark-200 mb-1">TTL</label>
                      <select value={recTtl} onChange={(e) => setRecTtl(e.target.value)} className="w-full px-2 py-1.5 border border-dark-500 rounded-md text-sm bg-dark-800 focus:ring-2 focus:ring-accent-500 outline-none">
                        {isCloudflare && <option value="1">Auto</option>}
                        <option value="60">1 min</option>
                        <option value="300">5 min</option>
                        <option value="3600">1 hour</option>
                        <option value="86400">1 day</option>
                        <option value="custom">Custom...</option>
                      </select>
                      {recTtl === "custom" && (
                        <input type="number" value={customTtl} onChange={e => setCustomTtl(e.target.value)}
                          placeholder="TTL in seconds" min="60"
                          className="w-full mt-1 px-2 py-1.5 border border-dark-500 rounded-md text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                      )}
                    </div>
                    {recType === "MX" && (
                      <div>
                        <label className="block text-xs font-medium text-dark-200 mb-1">Priority</label>
                        <input type="number" value={recPriority} onChange={(e) => setRecPriority(e.target.value)} min="0" max="65535" className="w-full px-2 py-1.5 border border-dark-500 rounded-md text-sm focus:ring-2 focus:ring-accent-500 outline-none" />
                      </div>
                    )}
                  </div>
                  {isCloudflare && ["A", "AAAA", "CNAME"].includes(recType) && (
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input type="checkbox" checked={recProxied} onChange={(e) => setRecProxied(e.target.checked)} className="w-4 h-4 text-warn-500 border-dark-500 rounded focus:ring-warn-500" />
                      <span className="text-sm text-dark-100">Proxied through Cloudflare (orange cloud)</span>
                    </label>
                  )}
                  <div className="flex items-center gap-2">
                    <button
                      onClick={handleSaveRecord}
                      disabled={savingRecord || !recName || !recContent}
                      className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50 flex items-center gap-2"
                    >
                      {savingRecord && (
                        <svg className="w-3.5 h-3.5 animate-spin" fill="none" viewBox="0 0 24 24">
                          <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                          <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                        </svg>
                      )}
                      {savingRecord ? "Saving..." : editingRecord ? "Update" : "Create"}
                    </button>
                    <button
                      onClick={() => setShowRecordForm(false)}
                      className="px-4 py-1.5 text-dark-300 border border-dark-600 rounded-lg text-sm font-medium hover:text-dark-100 hover:border-dark-400"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}

              {/* Import Zone File */}
              {showImport && (
                <div className="px-5 py-4 bg-dark-900 border-b border-dark-500 space-y-3">
                  <p className="text-xs text-dark-300">Paste BIND zone file content (one record per line):</p>
                  <textarea value={importText} onChange={e => setImportText(e.target.value)}
                    rows={8} placeholder={"@ 3600 IN A 1.2.3.4\nwww 3600 IN CNAME example.com.\n@ 3600 IN MX 10 mail.example.com."}
                    className="w-full px-3 py-2 border border-dark-500 rounded-lg text-xs font-mono focus:ring-2 focus:ring-accent-500 outline-none" />
                  <button disabled={importing || !importText.trim()} onClick={handleImport}
                    className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50">
                    {importing ? "Importing..." : "Import Records"}
                  </button>
                </div>
              )}

              {/* Zone Templates */}
              {showTemplates && (
                <div className="px-5 py-4 bg-dark-900 border-b border-dark-500">
                  <p className="text-xs text-dark-300 mb-3">Apply a record template:</p>
                  <div className="flex gap-2 flex-wrap">
                    <button onClick={() => applyTemplate('website')} className="px-3 py-1.5 bg-dark-700 text-dark-100 rounded text-xs hover:bg-dark-600">
                      Website (A + www)
                    </button>
                    <button onClick={() => applyTemplate('email')} className="px-3 py-1.5 bg-dark-700 text-dark-100 rounded text-xs hover:bg-dark-600">
                      Email (MX + SPF + DMARC)
                    </button>
                    <button onClick={() => applyTemplate('full')} className="px-3 py-1.5 bg-dark-700 text-dark-100 rounded text-xs hover:bg-dark-600">
                      Full Setup (All)
                    </button>
                  </div>
                </div>
              )}

              {/* Search & Filter */}
              <div className="px-4 sm:px-5 py-3 border-b border-dark-600 flex gap-2">
                <input value={recordSearch} onChange={e => setRecordSearch(e.target.value)}
                  placeholder="Search records..." className="flex-1 px-3 py-1.5 border border-dark-500 rounded text-sm bg-dark-900 text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none" />
                <select value={typeFilter} onChange={e => setTypeFilter(e.target.value)}
                  className="px-2 py-1.5 border border-dark-500 rounded text-sm bg-dark-900 text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none">
                  <option value="">All Types</option>
                  {RECORD_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>

              {/* Records — Desktop Table */}
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="bg-dark-900 text-left">
                      <th className="w-8 px-2">
                        <input type="checkbox"
                          checked={selectedRecords.size === filteredRecords.length && filteredRecords.length > 0}
                          onChange={() => {
                            if (selectedRecords.size === filteredRecords.length) setSelectedRecords(new Set());
                            else setSelectedRecords(new Set(filteredRecords.map(r => r.id)));
                          }}
                          className="w-3.5 h-3.5 accent-rust-500" />
                      </th>
                      <th className="px-4 py-2.5 text-xs font-medium text-dark-200 uppercase font-mono tracking-widest w-20">Type</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-dark-200 uppercase font-mono tracking-widest">Name</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-dark-200 uppercase font-mono tracking-widest">Content</th>
                      <th className="px-4 py-2.5 text-xs font-medium text-dark-200 uppercase font-mono tracking-widest w-16">TTL</th>
                      {isCloudflare && (
                        <th className="px-4 py-2.5 text-xs font-medium text-dark-200 uppercase font-mono tracking-widest w-16">Proxy</th>
                      )}
                      <th className="px-4 py-2.5 text-xs font-medium text-dark-200 uppercase font-mono tracking-widest w-20">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-dark-600">
                    {filteredRecords.map((r) => (
                      <tr key={r.id} className="table-row-hover">
                        <td className="px-2">
                          <input type="checkbox"
                            checked={selectedRecords.has(r.id)}
                            onChange={() => {
                              const next = new Set(selectedRecords);
                              if (next.has(r.id)) next.delete(r.id); else next.add(r.id);
                              setSelectedRecords(next);
                            }}
                            className="w-3.5 h-3.5 accent-rust-500" />
                        </td>
                        <td className="px-4 py-2.5">
                          <span className={`inline-flex px-2 py-0.5 rounded text-xs font-medium ${typeColor[r.type] || "bg-dark-700 text-dark-200"}`}>
                            {r.type}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-dark-50 truncate max-w-48">{r.name}</td>
                        <td className="px-4 py-2.5 font-mono text-xs text-dark-200 truncate max-w-64">{r.content}</td>
                        <td className="px-4 py-2.5 text-xs text-dark-200 font-mono">{ttlLabel(r.ttl)}</td>
                        {isCloudflare && (
                          <td className="px-4 py-2.5">
                            {r.proxied !== undefined && (
                              <span className={`inline-block w-3 h-3 rounded-full ${r.proxied ? "bg-warn-400" : "bg-dark-500"}`} title={r.proxied ? "Proxied" : "DNS only"} />
                            )}
                          </td>
                        )}
                        <td className="px-4 py-2.5">
                          <div className="flex items-center gap-1">
                            <button onClick={() => checkPropagation(r.name, r.type)} disabled={checkingProp === r.name}
                              title="Check propagation" className="p-1 text-dark-300 hover:text-dark-100 disabled:opacity-50">
                              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                                <path strokeLinecap="round" strokeLinejoin="round" d="M12 21a9.004 9.004 0 008.716-6.747M12 21a9.004 9.004 0 01-8.716-6.747M12 21c2.485 0 4.5-4.03 4.5-9S14.485 3 12 3m0 18c-2.485 0-4.5-4.03-4.5-9S9.515 3 12 3m0 0a8.997 8.997 0 017.843 4.582M12 3a8.997 8.997 0 00-7.843 4.582m15.686 0A11.953 11.953 0 0112 10.5c-2.998 0-5.74-1.1-7.843-2.918m15.686 0A8.959 8.959 0 0121 12c0 .778-.099 1.533-.284 2.253m0 0A17.919 17.919 0 0112 16.5c-3.162 0-6.133-.815-8.716-2.247m0 0A9.015 9.015 0 013 12c0-1.605.42-3.113 1.157-4.418" />
                              </svg>
                            </button>
                            <button onClick={() => openRecordForm(r)} className="p-1 text-dark-300 hover:text-accent-400" title="Edit">
                              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                                <path strokeLinecap="round" strokeLinejoin="round" d="m16.862 4.487 1.687-1.688a1.875 1.875 0 1 1 2.652 2.652L10.582 16.07a4.5 4.5 0 0 1-1.897 1.13L6 18l.8-2.685a4.5 4.5 0 0 1 1.13-1.897l8.932-8.931Zm0 0L19.5 7.125" />
                              </svg>
                            </button>
                            <button onClick={() => handleDeleteRecord(r)} className="p-1 text-dark-300 hover:text-danger-500" title="Delete">
                              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                                <path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" />
                              </svg>
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {filteredRecords.length === 0 && (
                      <tr>
                        <td colSpan={isCloudflare ? 7 : 6} className="px-4 py-8 text-center text-dark-300 text-sm">
                          {records.length === 0 ? "No DNS records found" : "No records match your search"}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {/* Records — Mobile Cards */}
              <div className="md:hidden divide-y divide-dark-600">
                {filteredRecords.map((r) => (
                  <div key={r.id} className="px-4 py-3 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className={`inline-flex px-2 py-0.5 rounded text-xs font-medium shrink-0 ${typeColor[r.type] || "bg-dark-700 text-dark-200"}`}>
                          {r.type}
                        </span>
                        <span className="font-mono text-xs text-dark-50 truncate">{r.name}</span>
                      </div>
                      <div className="flex items-center gap-0.5 shrink-0 ml-2">
                        {isCloudflare && r.proxied !== undefined && (
                          <span className={`inline-block w-2.5 h-2.5 rounded-full mr-1 ${r.proxied ? "bg-warn-400" : "bg-dark-500"}`} />
                        )}
                        <button onClick={() => checkPropagation(r.name, r.type)} disabled={checkingProp === r.name}
                          className="p-1.5 text-dark-300 hover:text-dark-100 disabled:opacity-50" title="Check propagation">
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="M12 21a9.004 9.004 0 008.716-6.747M12 21a9.004 9.004 0 01-8.716-6.747M12 21c2.485 0 4.5-4.03 4.5-9S14.485 3 12 3m0 18c-2.485 0-4.5-4.03-4.5-9S9.515 3 12 3m0 0a8.997 8.997 0 017.843 4.582M12 3a8.997 8.997 0 00-7.843 4.582m15.686 0A11.953 11.953 0 0112 10.5c-2.998 0-5.74-1.1-7.843-2.918m15.686 0A8.959 8.959 0 0121 12c0 .778-.099 1.533-.284 2.253m0 0A17.919 17.919 0 0112 16.5c-3.162 0-6.133-.815-8.716-2.247m0 0A9.015 9.015 0 013 12c0-1.605.42-3.113 1.157-4.418" />
                          </svg>
                        </button>
                        <button onClick={() => openRecordForm(r)} className="p-1.5 text-dark-300 hover:text-accent-400">
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="m16.862 4.487 1.687-1.688a1.875 1.875 0 1 1 2.652 2.652L10.582 16.07a4.5 4.5 0 0 1-1.897 1.13L6 18l.8-2.685a4.5 4.5 0 0 1 1.13-1.897l8.932-8.931Zm0 0L19.5 7.125" />
                          </svg>
                        </button>
                        <button onClick={() => handleDeleteRecord(r)} className="p-1.5 text-dark-300 hover:text-danger-500">
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                            <path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" />
                          </svg>
                        </button>
                      </div>
                    </div>
                    <div className="flex items-center gap-3 text-xs">
                      <span className="font-mono text-dark-300 truncate">{r.content}</span>
                      <span className="text-dark-500 shrink-0">{ttlLabel(r.ttl)}</span>
                    </div>
                  </div>
                ))}
                {filteredRecords.length === 0 && (
                  <div className="px-4 py-8 text-center text-dark-300 text-sm">
                    {records.length === 0 ? "No DNS records found" : "No records match your search"}
                  </div>
                )}
              </div>

              {/* Propagation Results */}
              {propagation && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-4">
                    <div className="flex items-center justify-between mb-3">
                      <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                        Propagation: {propagation.name} ({propagation.type})
                      </h4>
                      <button onClick={() => setPropagation(null)} className="text-xs text-dark-300 hover:text-dark-100">Close</button>
                    </div>
                    <div className="space-y-2">
                      {propagation.results.map((r, i) => (
                        <div key={i} className="flex items-center gap-3 text-xs">
                          <div className={`w-2.5 h-2.5 rounded-full shrink-0 ${r.found ? "bg-rust-500" : "bg-danger-400"}`} />
                          <span className="text-dark-200 w-24">{r.label}</span>
                          <span className="text-dark-300 font-mono w-32">{r.resolver}</span>
                          <span className={`font-mono truncate ${r.found ? "text-dark-100" : "text-danger-400"}`}>{r.value}</span>
                        </div>
                      ))}
                    </div>
                    <p className={`text-xs mt-3 font-medium ${propagation.fully_propagated ? "text-rust-400" : "text-warn-400"}`}>
                      {propagation.propagated}/{propagation.total} resolvers responding
                    </p>
                  </div>
                </div>
              )}

              {/* DNSSEC Status & Registrar Keys (Feature #7) */}
              {showDnssec && dnssec && dnssec.supported && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-4 space-y-4">
                    <div className="flex items-center justify-between gap-3 flex-wrap">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                          DNSSEC — {selectedZone.domain}
                        </h4>
                        <span className={`px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider rounded ${
                          dnssec.active
                            ? "bg-rust-500/15 text-rust-400 border border-rust-500/20"
                            : "bg-dark-700 text-dark-300 border border-dark-500"
                        }`}>
                          {dnssec.active ? "Active" : "Disabled"}
                        </span>
                        {dnssec.nsec3param && (
                          <span className="px-2 py-0.5 text-[10px] font-mono bg-dark-800 text-dark-300 border border-dark-600 rounded">
                            NSEC3: {dnssec.nsec3param}
                          </span>
                        )}
                        {dnssec.manageable && dnssec.active && (
                          <span className="px-2 py-0.5 text-[10px] font-mono bg-dark-800 text-dark-300 border border-dark-600 rounded">
                            API Rectify: {dnssec.api_rectify ? "ON" : "OFF"}
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        {dnssec.manageable && !dnssec.active && (
                          <button
                            type="button"
                            disabled={updatingDnssec}
                            onClick={() => setDnssecEnabled(true)}
                            className="px-3 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50 transition-colors"
                          >
                            {updatingDnssec ? "Enabling..." : "Enable DNSSEC (ECDSA P-256)"}
                          </button>
                        )}
                        {dnssec.manageable && dnssec.active && (
                          <button
                            type="button"
                            disabled={updatingDnssec}
                            onClick={() =>
                              setPendingConfirm({
                                type: "disable-dnssec",
                                data: selectedZone,
                                label:
                                  `Disable DNSSEC and delete signing keys for ${selectedZone.domain}?\n\n` +
                                  "Remove the DS / DNSKEY record at your domain registrar first and wait for TTL expiry — disabling DNSSEC while DS records remain published causes SERVFAIL for validating resolvers.",
                              })
                            }
                            className="px-3 py-1.5 bg-danger-500/10 text-danger-400 border border-danger-500/20 rounded-lg text-xs font-medium hover:bg-danger-500/20 disabled:opacity-50 transition-colors"
                          >
                            {updatingDnssec ? "Disabling..." : "Disable DNSSEC"}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setShowDnssec(false)}
                          className="text-xs text-dark-300 hover:text-dark-100"
                        >
                          Close
                        </button>
                      </div>
                    </div>

                    {!dnssec.active ? (
                      <p className="text-xs text-dark-300">
                        {dnssec.manageable
                          ? "DNSSEC is not enabled for this zone. Enabling it creates an ECDSA P-256 (algorithm 13) CSK with RFC 9276 NSEC3 and automatic API rectification, then displays the DS and DNSKEY records to copy to your domain registrar."
                          : "DNSSEC is not active on this Cloudflare zone. Enable it in the Cloudflare dashboard to generate DS records."}
                      </p>
                    ) : dnssec.keys && dnssec.keys.length > 0 ? (
                      <div className="space-y-3">
                        <p className="text-xs text-dark-300">
                          Publish either the DS record (most registrars) or the DNSKEY fields (e.g. DENIC / .de registrars) at your domain registrar to complete the chain of trust.
                        </p>
                        {dnssec.keys.map((key) => (
                          <div key={key.id} className="bg-dark-800 rounded-lg border border-dark-600 p-3 space-y-3">
                            <div className="flex items-center gap-2 flex-wrap text-xs">
                              <span className="px-1.5 py-0.5 rounded font-mono uppercase bg-accent-500/15 text-accent-400">
                                {key.keytype}
                              </span>
                              <span className="font-mono text-dark-100">
                                Flags: {key.flags}
                              </span>
                              <span className="font-mono text-dark-200">
                                Algorithm: {key.algorithm_id ? `${key.algorithm_id} (${key.algorithm})` : key.algorithm}
                              </span>
                              {key.key_tag !== undefined && key.key_tag !== null && (
                                <span className="font-mono text-dark-200">
                                  Key Tag: {key.key_tag}
                                </span>
                              )}
                            </div>

                            {key.public_key && (
                              <div>
                                <div className="flex items-center justify-between mb-1">
                                  <span className="text-[11px] font-medium text-dark-300 uppercase font-mono">
                                    Public Key (DNSKEY)
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => copyDnssecText(`pub-${key.id}`, key.public_key)}
                                    className="text-[11px] text-accent-400 hover:text-accent-300 font-medium"
                                  >
                                    {copiedValue === `pub-${key.id}` ? "Copied" : "Copy"}
                                  </button>
                                </div>
                                <code className="block w-full px-2.5 py-1.5 bg-dark-900 border border-dark-600 rounded text-[11px] font-mono text-dark-100 break-all">
                                  {key.public_key}
                                </code>
                              </div>
                            )}

                            {key.ds.length > 0 && (
                              <div className="space-y-1.5">
                                <span className="text-[11px] font-medium text-dark-300 uppercase font-mono">
                                  DS Records
                                </span>
                                {key.ds.map((ds, idx) => (
                                  <div key={idx} className="flex items-center gap-2">
                                    <code className="flex-1 px-2.5 py-1.5 bg-dark-900 border border-dark-600 rounded text-[11px] font-mono text-dark-100 break-all">
                                      {ds}
                                    </code>
                                    <button
                                      type="button"
                                      onClick={() => copyDnssecText(`ds-${key.id}-${idx}`, ds)}
                                      className="shrink-0 px-2.5 py-1.5 bg-dark-700 hover:bg-dark-600 text-dark-200 rounded text-[11px] font-medium"
                                    >
                                      {copiedValue === `ds-${key.id}-${idx}` ? "Copied" : "Copy"}
                                    </button>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    ) : dnssec.ds_record ? (
                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-[11px] font-medium text-dark-300 uppercase font-mono">
                            DS Record
                          </span>
                          <button
                            type="button"
                            onClick={() => copyDnssecText("cf-ds", dnssec.ds_record || "")}
                            className="text-[11px] text-accent-400 hover:text-accent-300 font-medium"
                          >
                            {copiedValue === "cf-ds" ? "Copied" : "Copy"}
                          </button>
                        </div>
                        <code className="block w-full px-2.5 py-1.5 bg-dark-800 border border-dark-600 rounded text-[11px] font-mono text-dark-100 break-all">
                          {dnssec.ds_record}
                        </code>
                      </div>
                    ) : null}
                  </div>
                </div>
              )}

              {/* PowerDNS Zone Transfers (AXFR / Secondary NS) */}
              {showTransfers && !isCloudflare && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-4 space-y-4">
                    <div className="flex items-center justify-between gap-3 flex-wrap">
                      <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                        Zone Transfers (AXFR / Secondary NS) — {selectedZone.domain}
                      </h4>
                      <button
                        type="button"
                        onClick={() => setShowTransfers(false)}
                        className="text-xs text-dark-300 hover:text-dark-100"
                      >
                        Close
                      </button>
                    </div>
                    <p className="text-xs text-dark-300">
                      Configure per-zone PowerDNS secondary transfer permissions (<code className="font-mono text-dark-200">ALLOW-AXFR-FROM</code>) and notify targets (<code className="font-mono text-dark-200">ALSO-NOTIFY</code>). Requires <code className="font-mono text-dark-200">disable-axfr=no</code> and <code className="font-mono text-dark-200">primary=yes</code> in <code className="font-mono text-dark-200">pdns.conf</code>.
                    </p>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs font-medium text-dark-100 mb-1">
                          Allowed AXFR Sources (ALLOW-AXFR-FROM)
                        </label>
                        <textarea
                          value={axfrText}
                          onChange={(e) => setAxfrText(e.target.value)}
                          rows={4}
                          placeholder={"AUTO-NS\n204.42.254.5\n2001:db8::/32"}
                          className="w-full px-3 py-2 bg-dark-800 border border-dark-500 rounded-lg text-xs font-mono text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                        />
                        <p className="text-[11px] text-dark-300 mt-1">
                          One IPv4/IPv6 address, CIDR range, or <code className="font-mono">AUTO-NS</code> per line.
                        </p>
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-dark-100 mb-1">
                          Notify Targets (ALSO-NOTIFY)
                        </label>
                        <textarea
                          value={notifyText}
                          onChange={(e) => setNotifyText(e.target.value)}
                          rows={4}
                          placeholder={"204.42.254.5\n[2001:db8::1]:53"}
                          className="w-full px-3 py-2 bg-dark-800 border border-dark-500 rounded-lg text-xs font-mono text-dark-100 focus:ring-2 focus:ring-accent-500 outline-none"
                        />
                        <p className="text-[11px] text-dark-300 mt-1">
                          One secondary IP or <code className="font-mono">IP:port</code> per line (bracket IPv6 as <code className="font-mono">[addr]:port</code>).
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <button
                        type="button"
                        onClick={saveTransfers}
                        disabled={savingTransfers}
                        className="px-4 py-1.5 bg-rust-500 text-white rounded-lg text-xs font-medium hover:bg-rust-600 disabled:opacity-50 transition-colors"
                      >
                        {savingTransfers ? "Saving..." : "Save Transfer Settings"}
                      </button>
                      <button
                        type="button"
                        onClick={triggerNotify}
                        disabled={notifyingSecondaries}
                        className="px-4 py-1.5 bg-dark-700 text-dark-200 hover:bg-dark-600 hover:text-dark-100 border border-dark-600 rounded-lg text-xs font-medium disabled:opacity-50 transition-colors"
                      >
                        {notifyingSecondaries ? "Notifying..." : "Notify Secondaries"}
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* Health Check Results (Feature #6) */}
              {healthCheck && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-4">
                    <div className="flex items-center justify-between mb-3">
                      <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                        Health Check: {healthCheck.domain}
                      </h4>
                      <button onClick={() => setHealthCheck(null)} className="text-xs text-dark-300 hover:text-dark-100">Close</button>
                    </div>
                    <div className="space-y-2">
                      {healthCheck.checks?.map((c, i) => (
                        <div key={i} className="flex items-center gap-3 text-xs">
                          <div className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                            c.status === "pass" ? "bg-rust-500" :
                            c.status === "fail" ? "bg-danger-400" :
                            c.status === "warn" ? "bg-warn-400" : "bg-dark-400"
                          }`} />
                          <span className="text-dark-100 w-28 font-medium">{c.check}</span>
                          <span className={`font-mono truncate ${
                            c.status === "pass" ? "text-dark-200" :
                            c.status === "fail" ? "text-danger-400" :
                            c.status === "warn" ? "text-warn-400" : "text-dark-300"
                          }`}>{c.detail}</span>
                        </div>
                      ))}
                    </div>
                    <p className={`text-xs mt-3 font-medium ${
                      healthCheck.fail === 0 ? "text-rust-400" : "text-warn-400"
                    }`}>
                      {healthCheck.pass}/{healthCheck.total} checks passed
                      {healthCheck.fail > 0 && `, ${healthCheck.fail} failed`}
                    </p>
                  </div>
                </div>
              )}

              {/* Changelog (Feature #9) */}
              {showChangelog && changelog && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-4">
                    <div className="flex items-center justify-between mb-3">
                      <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                        DNS Changelog
                      </h4>
                      <button onClick={() => setShowChangelog(false)} className="text-xs text-dark-300 hover:text-dark-100">Close</button>
                    </div>
                    {changelog.entries?.length === 0 ? (
                      <p className="text-xs text-dark-300">No DNS changes recorded yet.</p>
                    ) : (
                      <div className="space-y-2 max-h-64 overflow-y-auto">
                        {changelog.entries?.map((entry, i) => (
                          <div key={i} className="flex items-start gap-3 text-xs py-1.5 border-b border-dark-700 last:border-0">
                            <span className={`shrink-0 px-1.5 py-0.5 rounded font-medium ${
                              entry.action.includes("create") ? "bg-rust-500/15 text-rust-400" :
                              entry.action.includes("delete") ? "bg-danger-500/15 text-danger-400" :
                              "bg-accent-500/15 text-accent-400"
                            }`}>
                              {entry.action.split(".").pop()}
                            </span>
                            <div className="min-w-0 flex-1">
                              {entry.details && <span className="text-dark-100 font-mono">{entry.details}</span>}
                              <span className="text-dark-300 ml-2">{entry.user}</span>
                            </div>
                            <span className="text-dark-400 shrink-0 font-mono">
                              {new Date(entry.time).toLocaleString()}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* DNS Analytics (Feature #11) */}
              {analytics && analytics.supported && analytics.available && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-4">
                    <div className="flex items-center justify-between mb-3">
                      <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                        DNS Analytics (24h)
                      </h4>
                    </div>
                    <div className="grid grid-cols-2 gap-4 mb-3">
                      <div>
                        <p className="text-xs text-dark-300">Total Queries</p>
                        <p className="text-lg font-semibold text-dark-50 font-mono">{analytics.total_queries?.toLocaleString()}</p>
                      </div>
                      <div>
                        <p className="text-xs text-dark-300">Avg Response</p>
                        <p className="text-lg font-semibold text-dark-50 font-mono">{analytics.avg_response_ms}ms</p>
                      </div>
                    </div>
                    {analytics.by_type && analytics.by_type.length > 0 && (
                      <div>
                        <p className="text-xs text-dark-300 mb-2">By Query Type</p>
                        <div className="flex gap-3 flex-wrap">
                          {analytics.by_type.map((t, i) => (
                            <div key={i} className="px-2.5 py-1.5 bg-dark-800 rounded border border-dark-600 text-xs">
                              <span className={`font-medium ${typeColor[t.type]?.split(" ")[1] || "text-dark-100"}`}>{t.type}</span>
                              <span className="text-dark-300 ml-2">{t.queries?.toLocaleString()}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}
              {analytics && analytics.supported && !analytics.available && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-3">
                    <p className="text-xs text-dark-300">{analytics.message || "DNS analytics not available for this zone."}</p>
                  </div>
                </div>
              )}

              {/* Cloudflare Zone Settings */}
              {selectedZone?.provider === "cloudflare" && cfSettings && (
                <div className="px-4 sm:px-5 py-4 border-t border-dark-600">
                  <div className="bg-dark-900 rounded-lg border border-dark-500 p-4 space-y-4">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest">
                        Cloudflare Settings
                      </h4>
                      {cfMsg && (
                        <span className={`text-xs ${cfMsg.includes("failed") || cfMsg.includes("Failed") ? "text-danger-400" : "text-rust-400"}`}>
                          {cfMsg}
                        </span>
                      )}
                    </div>

                    {/* Cache Purge */}
                    <div className="flex items-center gap-3">
                      <button
                        disabled={cfCachePurging}
                        onClick={() => setPendingConfirm({ type: "purge-everything", data: null, label: "Purge the ENTIRE Cloudflare cache for this zone?" })}
                        className="px-3 py-1.5 bg-warn-500/10 text-warn-400 rounded-lg text-xs font-medium hover:bg-warn-500/20 disabled:opacity-50 transition-colors"
                      >
                        {cfCachePurging ? "Purging..." : "Purge Entire Cache"}
                      </button>
                      <span className="text-xs text-dark-400">Clears all cached resources for this zone</span>
                    </div>

                    {/* Security Level */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs font-medium text-dark-200 mb-1">Security Level</label>
                        <select
                          value={cfSettings.security_level || "medium"}
                          disabled={cfSettingUpdating === "security_level"}
                          onChange={(e) => updateCfSetting("security_level", e.target.value)}
                          className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none"
                        >
                          <option value="off">Off</option>
                          <option value="essentially_off">Essentially Off</option>
                          <option value="low">Low</option>
                          <option value="medium">Medium</option>
                          <option value="high">High</option>
                          <option value="under_attack">Under Attack</option>
                        </select>
                      </div>

                      {/* SSL Mode */}
                      <div>
                        <label className="block text-xs font-medium text-dark-200 mb-1">SSL Mode</label>
                        <select
                          value={cfSettings.ssl || "full"}
                          disabled={cfSettingUpdating === "ssl"}
                          onChange={(e) => updateCfSetting("ssl", e.target.value)}
                          className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none"
                        >
                          <option value="off">Off</option>
                          <option value="flexible">Flexible</option>
                          <option value="full">Full</option>
                          <option value="strict">Full (Strict)</option>
                        </select>
                      </div>

                      {/* Min TLS Version */}
                      <div>
                        <label className="block text-xs font-medium text-dark-200 mb-1">Min TLS Version</label>
                        <select
                          value={cfSettings.min_tls_version || "1.0"}
                          disabled={cfSettingUpdating === "min_tls_version"}
                          onChange={(e) => updateCfSetting("min_tls_version", e.target.value)}
                          className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500 outline-none"
                        >
                          <option value="1.0">TLS 1.0</option>
                          <option value="1.1">TLS 1.1</option>
                          <option value="1.2">TLS 1.2</option>
                          <option value="1.3">TLS 1.3</option>
                        </select>
                      </div>
                    </div>

                    {/* Toggle Settings */}
                    <div className="flex flex-wrap gap-3">
                      <button
                        disabled={cfSettingUpdating === "development_mode"}
                        onClick={() => updateCfSetting("development_mode", cfSettings.development_mode === "on" ? "off" : "on")}
                        className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors disabled:opacity-50 ${
                          cfSettings.development_mode === "on"
                            ? "bg-warn-500/10 text-warn-400 hover:bg-warn-500/20"
                            : "bg-dark-700 text-dark-200 hover:bg-dark-600"
                        }`}
                      >
                        {cfSettingUpdating === "development_mode" ? "..." : cfSettings.development_mode === "on" ? "Dev Mode: ON" : "Dev Mode: OFF"}
                      </button>

                      <button
                        disabled={cfSettingUpdating === "always_use_https"}
                        onClick={() => updateCfSetting("always_use_https", cfSettings.always_use_https === "on" ? "off" : "on")}
                        className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors disabled:opacity-50 ${
                          cfSettings.always_use_https === "on"
                            ? "bg-rust-500/10 text-rust-400 hover:bg-rust-500/20"
                            : "bg-dark-700 text-dark-200 hover:bg-dark-600"
                        }`}
                      >
                        {cfSettingUpdating === "always_use_https" ? "..." : cfSettings.always_use_https === "on" ? "Always HTTPS: ON" : "Always HTTPS: OFF"}
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
      </div>
    </div>
  );
}
