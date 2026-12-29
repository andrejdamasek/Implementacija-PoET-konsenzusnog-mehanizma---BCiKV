/**
 * Proof of Elapsed Time Consensus Lab — UI Controller
 * Zero-dependency ES6 controller wired to window.PoETLab.
 */
(function () {
  'use strict';

  const { PoETEngine, isSecureCrypto, cryptoModeLabel, APPROVED_MRENCLAVE } = window.PoETLab;

  const state = {
    engine: null,
    validation: { valid: true, results: [] },
    selectedBlockIndex: 0,
    speedMultiplier: 4, // 4× Demo default (1× Real-Time toggleable)
    isMining: false,
    autoRunning: false,
    autoTimerId: null,
    expandedFields: new Set(),
    liveBids: new Map(), // nodeAddress -> { progress, waitMs, elapsedMs, status }
    lastSybilResult: null,
    lastAttack1: null,
    lastAttack2: null,
    lastAttack3: null
  };

  // Cached DOM references (populated on DOMContentLoaded)
  const el = {};

  const IDs = [
    'crypto-mode-badge',
    'fallback-banner',
    'kpi-integrity',
    'kpi-integrity-sub',
    'kpi-height',
    'kpi-height-sub',
    'kpi-block-time',
    'kpi-block-time-sub',
    'kpi-verified',
    'kpi-verified-sub',
    'kpi-quarantined',
    'kpi-quarantined-sub',
    'race-status',
    'target-time-slider',
    'target-time-value',
    'speed-1x',
    'speed-4x',
    'btn-mine-round',
    'btn-auto-run',
    'btn-fast-10',
    'btn-reset',
    'formula-local-mean',
    'formula-expected-time',
    'nodes-summary-badge',
    'nodes-table-body',
    'add-node-form',
    'new-node-name',
    'new-node-hardware',
    'btn-add-node',
    'mempool-count-badge',
    'tx-form',
    'tx-from',
    'tx-to',
    'tx-amount',
    'btn-queue-tx',
    'mempool-list',
    'balances-list',
    'btn-attack-rogue',
    'attack-1-result',
    'tamper-block-select',
    'btn-attack-tamper',
    'btn-restore-chain',
    'attack-2-result',
    'btn-attack-rigged',
    'attack-3-result',
    'sybil-slider',
    'sybil-slider-value',
    'btn-attack-sybil',
    'attack-4-result',
    'sybil-seg-attacker',
    'sybil-seg-honest',
    'sybil-legend-attacker',
    'sybil-legend-honest',
    'log-count-badge',
    'btn-clear-log',
    'security-log-list',
    'block-strip',
    'inspector-title',
    'inspector-status-badge',
    'btn-inspector-tamper',
    'inspector-body',
    'chart-intervals',
    'chart-fairness'
  ];

  // ---------------------------------------------------------------------------
  // Formatting & Safe HTML Helpers
  // ---------------------------------------------------------------------------

  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtSec(ms) {
    if (ms == null || !Number.isFinite(ms)) return '—';
    return (ms / 1000).toFixed(2) + ' s';
  }

  function fmtTime(iso) {
    try {
      const d = new Date(iso);
      return d.toTimeString().slice(0, 8);
    } catch (_e) {
      return '--:--:--';
    }
  }

  function truncHex(hex, head = 12, tail = 10) {
    if (!hex) return '—';
    const s = String(hex);
    if (s.length <= head + tail + 3) return s;
    return s.slice(0, head) + '…' + s.slice(-tail);
  }

  function hardwareBadgeClass(node) {
    if (!node.verified) return 'badge-crimson';
    if (node.compromised) return 'badge-amber';
    return 'badge-emerald';
  }

  function nodeStatusInfo(node) {
    if (node.quarantined) return { label: 'QUARANTINED', cls: 'badge-crimson' };
    if (state.engine.authority.isRevoked(node.enclaveId)) {
      return { label: 'REVOKED', cls: 'badge-crimson' };
    }
    if (!node.verified) return { label: 'UNVERIFIED', cls: 'badge-crimson' };
    if (!node.active) return { label: 'PAUSED', cls: '' };
    return { label: 'ATTESTED', cls: 'badge-emerald' };
  }

  function getValidationForBlock(blockIndex) {
    return (
      state.validation.results.find((r) => r.block === blockIndex) || {
        block: blockIndex,
        valid: true,
        reasons: [],
        checks: {}
      }
    );
  }

  function setBusy(busy) {
    state.isMining = busy;
    el['btn-mine-round'].disabled = busy || state.engine.isTampered;
    el['btn-fast-10'].disabled = busy || state.engine.isTampered;
    el['btn-attack-rogue'].disabled = busy || state.engine.isTampered;
    el['btn-attack-rigged'].disabled = busy || state.engine.isTampered;
    el['btn-reset'].disabled = busy;
  }

  function stopAutoRun() {
    state.autoRunning = false;
    if (state.autoTimerId) {
      clearTimeout(state.autoTimerId);
      state.autoTimerId = null;
    }
    el['btn-auto-run'].textContent = 'Auto-Run';
    el['btn-auto-run'].classList.remove('btn-amber');
  }

  function scheduleNextAutoRound() {
    if (!state.autoRunning) return;
    if (state.engine.isTampered) {
      stopAutoRun();
      return;
    }
    state.autoTimerId = setTimeout(async () => {
      if (!state.autoRunning || state.isMining) return;
      await runAnimatedRound();
      if (state.autoRunning) {
        scheduleNextAutoRound();
      }
    }, 350);
  }

  // ---------------------------------------------------------------------------
  // Refresh & Master Render
  // ---------------------------------------------------------------------------

  async function revalidateAndRender() {
    state.validation = await state.engine.validationCheck();
    renderAll();
  }

  function renderAll() {
    renderKPIs();
    renderFormulaBar();
    renderNodesTable();
    renderMempoolAndBalances();
    renderSecurityLab();
    renderSecurityLog();
    renderBlockStrip();
    renderInspector();
    renderCharts();
    syncActionStates();
  }

  function syncActionStates() {
    const tampered = state.engine.isTampered;
    el['btn-mine-round'].disabled = state.isMining || tampered;
    el['btn-fast-10'].disabled = state.isMining || tampered;
    el['btn-attack-rogue'].disabled = state.isMining || tampered;
    el['btn-attack-rigged'].disabled = state.isMining || tampered;
    el['btn-auto-run'].disabled = tampered && !state.autoRunning;
    el['btn-restore-chain'].classList.toggle('hidden', !tampered);
  }

  function renderKPIs() {
    const valid = state.validation.valid;
    el['kpi-integrity'].textContent = valid ? 'VALID' : 'TAMPERED';
    el['kpi-integrity'].className = 'kpi-value ' + (valid ? 'is-valid' : 'is-tampered');
    el['kpi-integrity-sub'].textContent = valid
      ? 'All blocks & certs verified'
      : `Mismatch detected at Block #${state.engine.lastTamperedBlock ?? '?'}`;

    const height = state.engine.chain.length - 1;
    el['kpi-height'].textContent = '#' + height;
    el['kpi-height-sub'].textContent =
      height === 0 ? 'Genesis anchored' : `${height} mined block${height === 1 ? '' : 's'}`;

    const avgMs = state.engine.getObservedAvgBlockTimeMs();
    el['kpi-block-time'].textContent =
      `${fmtSec(state.engine.targetBlockTimeMs)} / ${avgMs ? fmtSec(avgMs) : '—'}`;
    el['kpi-block-time-sub'].textContent = avgMs
      ? `Observed across ${height} block${height === 1 ? '' : 's'}`
      : 'Mine blocks to measure';

    const verifiedActive = state.engine.getActiveVerifiedNodes().length;
    const totalVerified = state.engine.nodes.filter((n) => n.verified).length;
    el['kpi-verified'].textContent = `${verifiedActive} / ${totalVerified}`;
    el['kpi-verified-sub'].textContent =
      verifiedActive === 0 ? 'No verified nodes active!' : 'CA-attested enclaves';
    el['kpi-verified'].className = 'kpi-value ' + (verifiedActive === 0 ? 'is-tampered' : '');

    const quarantined = state.engine.getQuarantinedNodes().length;
    el['kpi-quarantined'].textContent = String(quarantined);
    el['kpi-quarantined'].className = 'kpi-value ' + (quarantined > 0 ? 'is-warn' : '');
    el['kpi-quarantined-sub'].textContent =
      quarantined > 0
        ? `z-test flagged ${quarantined} node${quarantined === 1 ? '' : 's'}`
        : `z-test threshold: z > ${state.engine.zTestMax.toFixed(1)}`;
  }

  function renderFormulaBar() {
    const nVerified = state.engine.getActiveVerifiedNodes().length;
    const tSec = state.engine.targetBlockTimeMs / 1000;
    const localMeanSec = (state.engine.getLocalMeanWaitTime() / 1000).toFixed(2);
    el['formula-local-mean'].textContent =
      `${nVerified} × ${tSec.toFixed(2)} s = ${localMeanSec} s`;
    el['formula-expected-time'].textContent = `T_target = ${tSec.toFixed(2)} s`;
    el['target-time-value'].textContent = `${tSec.toFixed(1)} s`;
  }

  function renderNodesTable() {
    const tbody = el['nodes-table-body'];
    const nodes = state.engine.nodes;
    const activeVerified = state.engine.getActiveVerifiedNodes().length;
    el['nodes-summary-badge'].textContent = `${activeVerified} attested active`;
    el['nodes-summary-badge'].className =
      'badge ' + (activeVerified > 0 ? 'badge-emerald' : 'badge-crimson');

    if (nodes.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="8" class="empty-state">No nodes registered. Add a node below.</td></tr>';
      return;
    }

    const totalWins = nodes.reduce((acc, n) => acc + n.wins, 0);

    tbody.innerHTML = nodes
      .map((node) => {
        const status = nodeStatusInfo(node);
        const zInfo = state.engine.evaluateZTest(node);
        const revoked = state.engine.authority.isRevoked(node.enclaveId);
        const sharePct = totalWins > 0 ? ((node.wins / totalWins) * 100).toFixed(1) + '%' : '—';
        const bid = state.liveBids.get(node.nodeAddress);

        let rowCls = '';
        if (bid && bid.status === 'WINNER') rowCls = 'is-winner';
        else if (bid && bid.status === 'REJECTED') rowCls = 'is-rejected';
        else if (!node.active && !node.quarantined) rowCls = 'is-paused';

        let timerLabel = 'Idle';
        let timerRight = node.lastWaitMs != null ? `last ${fmtSec(node.lastWaitMs)}` : '—';
        let progress = 0;
        let fillCls = '';
        let metaCls = '';

        if (bid) {
          progress = Math.max(0, Math.min(100, bid.progress || 0));
          if (bid.status === 'RACING') {
            const rem = Math.max(0, bid.waitMs - bid.elapsedMs);
            timerLabel = `Waiting ${(rem / 1000).toFixed(2)}s`;
            timerRight = fmtSec(bid.waitMs);
          } else if (bid.status === 'WINNER') {
            timerLabel = 'WINNER';
            timerRight = fmtSec(bid.waitMs);
            fillCls = 'is-winner';
            metaCls = 'is-winner';
            progress = 100;
          } else if (bid.status === 'REJECTED') {
            timerLabel = 'REJECTED';
            timerRight = fmtSec(bid.waitMs);
            fillCls = 'is-rejected';
            metaCls = 'is-rejected';
            progress = 100;
          } else if (bid.status === 'STANDBY') {
            timerLabel = 'Standby';
            timerRight = fmtSec(bid.waitMs);
          }
        }

        let zCls = 'z-score';
        if (zInfo.zScore > state.engine.zTestMax) zCls += ' is-flagged';
        else if (zInfo.zScore > 2.0) zCls += ' is-elevated';

        const zDisplay =
          node.verified && node.roundsParticipated > 0 ? zInfo.zScore.toFixed(2) : '—';

        const revokeBtn = node.quarantined || revoked
          ? `<button type="button" class="btn btn-xs btn-emerald" data-action="restore" data-addr="${escapeHtml(node.nodeAddress)}">Restore</button>`
          : `<button type="button" class="btn btn-xs" data-action="revoke" data-addr="${escapeHtml(node.nodeAddress)}">Revoke</button>`;

        return `
          <tr class="${rowCls}" data-node-row="${escapeHtml(node.nodeAddress)}">
            <td>
              <div class="node-identity">
                <span class="node-addr">${escapeHtml(node.nodeAddress)}</span>
                <span class="node-enc">${escapeHtml(node.enclaveId)}</span>
              </div>
            </td>
            <td>
              <span class="badge ${hardwareBadgeClass(node)}">${escapeHtml(node.hardwareModel)}</span>
            </td>
            <td>
              <span class="badge ${status.cls}">${status.label}</span>
            </td>
            <td class="timer-cell">
              <div class="timer-meta ${metaCls}">
                <span data-timer-label>${timerLabel}</span>
                <span data-timer-right>${timerRight}</span>
              </div>
              <div class="timer-track">
                <div class="timer-fill ${fillCls}" data-timer-fill style="width:${progress.toFixed(1)}%;"></div>
              </div>
            </td>
            <td class="mono tabular">${node.wins}</td>
            <td class="mono tabular">${sharePct}</td>
            <td><span class="${zCls}" title="${escapeHtml(node.quarantineReason || `Expected wins: ${zInfo.expectedWins.toFixed(1)} over ${zInfo.totalRounds} rounds`)}">${zDisplay}</span></td>
            <td>
              <div class="row-actions">
                <button type="button" class="btn btn-xs" data-action="toggle" data-addr="${escapeHtml(node.nodeAddress)}" ${node.quarantined ? 'disabled' : ''}>${node.active ? 'Pause' : 'Resume'}</button>
                ${revokeBtn}
                <button type="button" class="btn btn-xs btn-danger" data-action="remove" data-addr="${escapeHtml(node.nodeAddress)}" aria-label="Remove ${escapeHtml(node.nodeAddress)}">×</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  function renderMempoolAndBalances() {
    const pending = state.engine.pendingTransactions;
    el['mempool-count-badge'].textContent = `${pending.length} pending`;
    if (pending.length === 0) {
      el['mempool-list'].innerHTML = '<li class="empty-state">Mempool is empty.</li>';
    } else {
      el['mempool-list'].innerHTML = pending
        .map((tx) => {
          const fromLabel = tx.fromAddress ? escapeHtml(tx.fromAddress) : 'COINBASE';
          return `
            <li class="tx-item">
              <span>${fromLabel} → ${escapeHtml(tx.toAddress)}</span>
              <span class="tx-amount">+${escapeHtml(tx.amount)}</span>
            </li>
          `;
        })
        .join('');
    }

    const balances = state.engine.getBalances();
    if (balances.length === 0) {
      el['balances-list'].innerHTML = '<div class="empty-state">No balances yet.</div>';
    } else {
      el['balances-list'].innerHTML = balances
        .map(
          (b) => `
            <div class="balance-row">
              <span class="mono">${escapeHtml(b.address)}</span>
              <span class="balance-val">${b.balance.toLocaleString()}</span>
            </div>
          `
        )
        .join('');
    }
  }

  function renderSecurityLab() {
    // Populate tamper block selector
    const mined = state.engine.chain.slice(1);
    const select = el['tamper-block-select'];
    const currentVal = select.value;
    if (mined.length === 0) {
      select.innerHTML = '<option value="">Auto-mine &amp; tamper #1</option>';
    } else {
      select.innerHTML = mined
        .map((b) => `<option value="${b.block}">Block #${b.block} (${escapeHtml(b.validator)})</option>`)
        .join('');
      if (currentVal && mined.some((b) => String(b.block) === currentVal)) {
        select.value = currentVal;
      } else {
        select.value = String(mined[mined.length - 1].block);
      }
    }

    // Attack 1 status box
    if (state.lastAttack1) {
      el['attack-1-result'].className = 'attack-result is-blocked';
      el['attack-1-result'].textContent = state.lastAttack1;
    }

    // Attack 2 status box
    if (state.engine.isTampered) {
      const bIdx = state.engine.lastTamperedBlock;
      const v = getValidationForBlock(bIdx);
      el['attack-2-result'].className = 'attack-result is-alert';
      el['attack-2-result'].textContent =
        `TAMPERED Block #${bIdx}: ${v.reasons.join(' • ')}`;
    } else if (state.lastAttack2) {
      el['attack-2-result'].className = 'attack-result is-blocked';
      el['attack-2-result'].textContent = state.lastAttack2;
    }

    // Attack 3 status box
    if (state.lastAttack3) {
      el['attack-3-result'].className = 'attack-result ' + state.lastAttack3.cls;
      el['attack-3-result'].textContent = state.lastAttack3.text;
    }

    // Attack 4 slider + bar
    const share = Number(el['sybil-slider'].value) || 35;
    el['sybil-slider-value'].textContent = `${share}%`;
    if (state.lastSybilResult && state.lastSybilResult.attackerSharePct === share) {
      const r = state.lastSybilResult;
      el['sybil-seg-attacker'].style.width = `${r.attackerWinPct.toFixed(1)}%`;
      el['sybil-seg-honest'].style.width = `${r.honestWinPct.toFixed(1)}%`;
      el['sybil-legend-attacker'].textContent =
        `Attacker won: ${r.attackerWins}/${r.rounds} (${r.attackerWinPct.toFixed(1)}%)`;
      el['sybil-legend-honest'].textContent =
        `Honest TEEs won: ${r.honestWins}/${r.rounds} (${r.honestWinPct.toFixed(1)}%)`;
      el['attack-4-result'].className =
        'attack-result ' + (r.majorityControlled ? 'is-alert' : 'is-warn');
      el['attack-4-result'].textContent =
        `${r.attackerNodes} attacker vs ${r.honestNodes} honest verified TEEs (${r.expectedWinPct.toFixed(0)}% share) → attacker won ${r.attackerWinPct.toFixed(1)}% of ${r.rounds} blocks` +
        (r.majorityControlled ? ' — MAJORITY CONTROL ACHIEVED.' : '.');
    } else {
      el['sybil-seg-attacker'].style.width = `${share}%`;
      el['sybil-seg-honest'].style.width = `${100 - share}%`;
      el['sybil-legend-attacker'].textContent = `Attacker: ${share}% share`;
      el['sybil-legend-honest'].textContent = `Honest TEEs: ${100 - share}% share`;
    }
  }

  function renderSecurityLog() {
    const log = state.engine.securityLog;
    el['log-count-badge'].textContent = `${log.length} event${log.length === 1 ? '' : 's'}`;
    if (log.length === 0) {
      el['security-log-list'].innerHTML =
        '<li class="event-row"><span class="event-time">--:--:--</span><span class="badge">INFO</span><span class="event-msg">Log cleared.</span></li>';
      return;
    }

    el['security-log-list'].innerHTML = log
      .slice(0, 60)
      .map((entry) => {
        let cls = '';
        if (entry.level === 'VERIFIED') cls = 'badge-emerald';
        else if (entry.level === 'BLOCKED' || entry.level === 'ALERT') cls = 'badge-crimson';
        return `
          <li class="event-row">
            <span class="event-time">${fmtTime(entry.timestamp)}</span>
            <span class="badge ${cls}">${escapeHtml(entry.level)}</span>
            <span class="event-msg">${escapeHtml(entry.message)}</span>
          </li>
        `;
      })
      .join('');
  }

  function renderBlockStrip() {
    const chain = state.engine.chain;
    if (state.selectedBlockIndex >= chain.length) {
      state.selectedBlockIndex = chain.length - 1;
    }

    el['block-strip'].innerHTML = chain
      .map((block, i) => {
        const v = getValidationForBlock(block.block);
        const cls = [
          'block-tile',
          block.isGenesis ? 'is-genesis' : '',
          !v.valid ? 'is-invalid' : '',
          block.block === state.selectedBlockIndex ? 'is-selected' : ''
        ]
          .filter(Boolean)
          .join(' ');
        const tag = !v.valid
          ? '<span class="badge badge-crimson">BAD</span>'
          : block.isGenesis
            ? '<span class="badge">GEN</span>'
            : '<span class="badge badge-emerald">OK</span>';
        const arrow = i < chain.length - 1 ? '<span class="chain-arrow" aria-hidden="true">→</span>' : '';
        return `
          <button type="button" class="${cls}" role="listitem" data-block-index="${block.block}">
            <span class="block-tile-num">#${block.block} ${tag}</span>
            <span class="block-tile-val">${escapeHtml(block.validator)}</span>
            <span class="block-tile-wait">${block.isGenesis ? 'Anchor' : fmtSec(block.waitDurationMs)}</span>
          </button>${arrow}
        `;
      })
      .join('');
  }

  function cryptoFieldRow(id, label, value) {
    const expanded = state.expandedFields.has(id);
    const displayVal = !value ? '—' : expanded ? value : truncHex(value, 18, 12);
    const toggleBtn =
      value && value.length > 34
        ? `<button type="button" class="btn btn-xs" data-expand-field="${escapeHtml(id)}">${expanded ? 'Collapse' : 'Expand'}</button>`
        : '';
    const copyBtn = value
      ? `<button type="button" class="btn btn-xs" data-copy-value="${escapeHtml(value)}">Copy</button>`
      : '';
    return `
      <div class="crypto-row">
        <span class="crypto-key">${escapeHtml(label)}</span>
        <span class="crypto-val">${escapeHtml(displayVal)}</span>
        <span class="crypto-actions">${toggleBtn}${copyBtn}</span>
      </div>
    `;
  }

  function renderInspector() {
    const block = state.engine.chain[state.selectedBlockIndex] || state.engine.chain[0];
    if (!block) return;
    const v = getValidationForBlock(block.block);
    const cert = block.waitCertificate;

    el['inspector-title'].textContent = block.isGenesis
      ? 'Block #0 — Genesis Anchor Inspector'
      : `Block #${block.block} — ${block.validator} Inspector`;
    el['inspector-status-badge'].textContent = v.valid ? 'VALID' : 'INVALID';
    el['inspector-status-badge'].className = 'badge ' + (v.valid ? 'badge-emerald' : 'badge-crimson');

    const tamperBtn = el['btn-inspector-tamper'];
    if (block.isGenesis) {
      tamperBtn.disabled = true;
      tamperBtn.textContent = 'Tamper This Block';
      tamperBtn.className = 'btn btn-danger btn-xs';
      tamperBtn.dataset.mode = 'tamper';
    } else if (state.engine.isTampered) {
      tamperBtn.disabled = false;
      tamperBtn.textContent = 'Restore Valid Chain';
      tamperBtn.className = 'btn btn-emerald btn-xs';
      tamperBtn.dataset.mode = 'restore';
    } else {
      tamperBtn.disabled = false;
      tamperBtn.textContent = 'Tamper This Block';
      tamperBtn.className = 'btn btn-danger btn-xs';
      tamperBtn.dataset.mode = 'tamper';
    }

    const reasonsHtml =
      !v.valid && v.reasons.length > 0
        ? `<div class="inspector-reasons"><strong>Verification Failures:</strong><ul>${v.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ul></div>`
        : '';

    const checksList = [
      ['Hardware Attestation', v.checks.hardwareAttestation !== false],
      ['MRENCLAVE Approved', v.checks.mrenclaveMatch !== false],
      ['Not Revoked', v.checks.notRevoked !== false],
      ['PrevHash Bound', v.checks.prevHashBound !== false],
      ['Elapsed Time Valid', v.checks.elapsedTimeValid !== false],
      ['ECDSA P-256 Sig', v.checks.signatureValid !== false],
      ['Block SHA-256 Hash', v.checks.hashValid !== false]
    ];

    const checksHtml = checksList
      .map(
        ([label, ok]) =>
          `<div class="check-pill ${ok ? '' : 'is-fail'}">${ok ? '✓' : '✕'} ${escapeHtml(label)}</div>`
      )
      .join('');

    const txRows = Array.isArray(block.transactions) && block.transactions.length > 0
      ? block.transactions
          .map(
            (tx) => `
              <tr>
                <td class="mono">${tx.fromAddress ? escapeHtml(tx.fromAddress) : 'COINBASE'}</td>
                <td class="mono">${escapeHtml(tx.toAddress)}</td>
                <td class="mono tabular">${escapeHtml(tx.amount)}</td>
                <td class="muted">${escapeHtml(tx.memo || '—')}</td>
              </tr>
            `
          )
          .join('')
      : '<tr><td colspan="4" class="empty-state">No transactions in this block.</td></tr>';

    const bidPrefix = `b${block.block}`;
    el['inspector-body'].innerHTML = `
      ${reasonsHtml}
      <div class="inspector-meta">
        <div class="meta-box">
          <div class="meta-label">Block Height</div>
          <div class="meta-value">#${block.block}</div>
        </div>
        <div class="meta-box">
          <div class="meta-label">Timestamp</div>
          <div class="meta-value">${escapeHtml(String(block.timestamp).replace('T', ' ').slice(0, 19))} UTC</div>
        </div>
        <div class="meta-box">
          <div class="meta-label">Validator / Hardware</div>
          <div class="meta-value">${escapeHtml(block.validator)} (${escapeHtml(block.hardwareModel)})</div>
        </div>
        <div class="meta-box">
          <div class="meta-label">Wait / Local Mean</div>
          <div class="meta-value">${block.isGenesis ? 'Anchor' : `${fmtSec(block.waitDurationMs)} / ${fmtSec(block.localMeanWaitTimeMs)}`}</div>
        </div>
      </div>

      <div class="checks-grid">${checksHtml}</div>

      <div class="crypto-fields">
        ${cryptoFieldRow(`${bidPrefix}-hash`, 'Block Hash (SHA-256)', block.hash)}
        ${cryptoFieldRow(`${bidPrefix}-prev`, 'Previous Hash', block.previousHash)}
        ${cryptoFieldRow(`${bidPrefix}-mrenclave`, 'MRENCLAVE', block.mrenclave || APPROVED_MRENCLAVE)}
        ${
          cert
            ? cryptoFieldRow(`${bidPrefix}-ca-sig`, 'CA Attestation Sig (P-256)', cert.attestationCertificate.caSignature) +
              cryptoFieldRow(`${bidPrefix}-wait-sig`, 'WaitCertificate Sig (P-256)', cert.signature)
            : ''
        }
      </div>

      <div class="sub-heading" style="margin-top:4px;">Transactions (${Array.isArray(block.transactions) ? block.transactions.length : 0})</div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>From</th>
              <th>To</th>
              <th>Amount</th>
              <th>Memo</th>
            </tr>
          </thead>
          <tbody>${txRows}</tbody>
        </table>
      </div>
    `;
  }

  // ---------------------------------------------------------------------------
  // Crisp Inline SVG Telemetry Charts (Zero external chart libraries)
  // ---------------------------------------------------------------------------

  function renderCharts() {
    renderIntervalChart();
    renderFairnessChart();
  }

  function renderIntervalChart() {
    const container = el['chart-intervals'];
    const mined = state.engine.chain.slice(1);
    if (mined.length === 0) {
      container.innerHTML =
        '<div class="empty-state">Mine at least 1 block to plot wait intervals against Target Block Time.</div>';
      return;
    }

    const W = 540;
    const H = 240;
    const pad = { top: 20, right: 20, bottom: 38, left: 52 };
    const iw = W - pad.left - pad.right;
    const ih = H - pad.top - pad.bottom;

    const target = state.engine.targetBlockTimeMs;
    const maxData = Math.max(target * 1.35, ...mined.map((b) => b.waitDurationMs || 0));
    const yMax = Math.ceil(maxData / 1000) * 1000;

    const xOf = (idx) =>
      mined.length === 1 ? pad.left + iw / 2 : pad.left + (idx / (mined.length - 1)) * iw;
    const yOf = (val) => pad.top + ih - (val / yMax) * ih;

    // Gridlines (4 horizontal ticks)
    let grid = '';
    for (let t = 0; t <= 4; t++) {
      const val = (yMax * t) / 4;
      const y = yOf(val);
      grid += `<line x1="${pad.left}" y1="${y}" x2="${W - pad.right}" y2="${y}" stroke="#e2dfd7" stroke-width="1"/>`;
      grid += `<text x="${pad.left - 8}" y="${y + 4}" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="10" fill="#71717a">${Math.round(val)}</text>`;
    }

    // Target dashed line (drawn behind series) + label pill (drawn on top of series)
    const yTarget = yOf(target);
    const targetText = `target ${target} ms`;
    const targetPillW = targetText.length * 6 + 12;
    const targetLabelY = Math.max(pad.top + 4, yTarget - 18);
    const targetLine = `<line x1="${pad.left}" y1="${yTarget}" x2="${W - pad.right}" y2="${yTarget}" stroke="#b45309" stroke-width="1.5" stroke-dasharray="5 4"/>`;
    const targetPill = `
      <g>
        <rect x="${(W - pad.right - targetPillW).toFixed(1)}" y="${targetLabelY.toFixed(1)}" width="${targetPillW}" height="15" rx="3" fill="#ffffff" fill-opacity="0.95" stroke="#fde68a" stroke-width="1"/>
        <text x="${(W - pad.right - targetPillW / 2).toFixed(1)}" y="${(targetLabelY + 10.8).toFixed(1)}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.2" font-weight="500" fill="#b45309">${targetText}</text>
      </g>
    `;

    // Line path + dots
    const pts = mined.map((b, i) => `${xOf(i).toFixed(1)},${yOf(b.waitDurationMs).toFixed(1)}`).join(' ');
    const linePath =
      mined.length > 1
        ? `<polyline fill="none" stroke="#0f766e" stroke-width="2" points="${pts}"/>`
        : '';

    const dots = mined
      .map((b, i) => {
        const cx = xOf(i).toFixed(1);
        const cy = yOf(b.waitDurationMs).toFixed(1);
        const v = getValidationForBlock(b.block);
        const fill = v.valid ? '#0f766e' : '#b91c1c';
        return `<circle cx="${cx}" cy="${cy}" r="3.8" fill="${fill}" stroke="#ffffff" stroke-width="1.5"><title>Block #${b.block}: ${b.waitDurationMs} ms (${b.validator})</title></circle>`;
      })
      .join('');

    // X axis labels (sparse so never cluttered)
    const step = Math.max(1, Math.ceil(mined.length / 8));
    let xLabels = '';
    for (let i = 0; i < mined.length; i += step) {
      xLabels += `<text x="${xOf(i).toFixed(1)}" y="${H - 14}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="10" fill="#71717a">#${mined[i].block}</text>`;
    }
    if (mined.length > 1 && (mined.length - 1) % step !== 0) {
      const last = mined.length - 1;
      xLabels += `<text x="${xOf(last).toFixed(1)}" y="${H - 14}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="10" fill="#71717a">#${mined[last].block}</text>`;
    }

    container.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Block formation interval chart in milliseconds">
        ${grid}
        ${targetLine}
        ${linePath}
        ${dots}
        ${targetPill}
        <line x1="${pad.left}" y1="${pad.top + ih}" x2="${W - pad.right}" y2="${pad.top + ih}" stroke="#c9c4b8" stroke-width="1"/>
        ${xLabels}
        <text x="${pad.left}" y="${H - 2}" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#71717a">Block height (y-axis: wait ms)</text>
      </svg>
    `;
  }

  function renderFairnessChart() {
    const container = el['chart-fairness'];
    const nodes = state.engine.nodes;
    const totalWins = nodes.reduce((acc, n) => acc + n.wins, 0);
    if (nodes.length === 0 || totalWins === 0) {
      container.innerHTML =
        '<div class="empty-state">Mine blocks to visualize validator win share vs expected 1/N fairness.</div>';
      return;
    }

    const W = 540;
    const H = 240;
    const pad = { top: 24, right: 20, bottom: 50, left: 46 };
    const iw = W - pad.left - pad.right;
    const ih = H - pad.top - pad.bottom;

    const shares = nodes.map((n) => (n.wins / totalWins) * 100);
    const verifiedCount = Math.max(1, nodes.filter((n) => n.verified).length);
    const uniformPct = 100 / verifiedCount;
    const yMax = Math.min(100, Math.max(50, Math.ceil((Math.max(uniformPct, ...shares) + 12) / 10) * 10));

    const yOf = (pct) => pad.top + ih - (pct / yMax) * ih;
    const band = iw / nodes.length;
    const barW = Math.min(54, Math.max(16, band * 0.56));

    let grid = '';
    for (let t = 0; t <= 4; t++) {
      const pct = (yMax * t) / 4;
      const y = yOf(pct);
      grid += `<line x1="${pad.left}" y1="${y}" x2="${W - pad.right}" y2="${y}" stroke="#e2dfd7" stroke-width="1"/>`;
      grid += `<text x="${pad.left - 8}" y="${y + 4}" text-anchor="end" font-family="IBM Plex Mono, monospace" font-size="10" fill="#71717a">${Math.round(pct)}%</text>`;
    }

    const yUni = yOf(uniformPct);
    const uniText = `1/N = ${uniformPct.toFixed(1)}%`;
    const uniPillW = uniText.length * 6 + 12;
    const uniLabelY = Math.max(pad.top - 18, yUni - 19);
    const uniLine = `<line x1="${pad.left}" y1="${yUni}" x2="${W - pad.right}" y2="${yUni}" stroke="#b45309" stroke-width="1.5" stroke-dasharray="5 4"/>`;
    const uniPill = `
      <g>
        <rect x="${(W - pad.right - uniPillW).toFixed(1)}" y="${uniLabelY.toFixed(1)}" width="${uniPillW}" height="15" rx="3" fill="#ffffff" fill-opacity="0.96" stroke="#fde68a" stroke-width="1"/>
        <text x="${(W - pad.right - uniPillW / 2).toFixed(1)}" y="${(uniLabelY + 10.8).toFixed(1)}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.2" font-weight="500" fill="#b45309">${uniText}</text>
      </g>
    `;

    const bars = nodes
      .map((n, i) => {
        const pct = shares[i];
        const x = pad.left + i * band + (band - barW) / 2;
        const y = yOf(pct);
        const h = Math.max(2, pad.top + ih - y);
        const isFlagged = n.quarantined || !n.verified || n.compromised;
        const color = isFlagged ? '#b91c1c' : '#0f766e';
        const zInfo = state.engine.evaluateZTest(n);
        const shortName = n.nodeAddress.length > 11 ? n.nodeAddress.slice(0, 10) + '…' : n.nodeAddress;
        const zText = n.verified && n.roundsParticipated > 0 ? `z=${zInfo.zScore.toFixed(1)}` : 'unver.';
        return `
          <g>
            <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="2" fill="${color}">
              <title>${escapeHtml(n.nodeAddress)}: ${n.wins} wins (${pct.toFixed(1)}%), ${zText}</title>
            </rect>
            <text x="${(x + barW / 2).toFixed(1)}" y="${Math.max(pad.top + 10, y - 5).toFixed(1)}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#18181b">${pct.toFixed(0)}%</text>
            <text x="${(x + barW / 2).toFixed(1)}" y="${H - 28}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="9.5" fill="#52525b">${escapeHtml(shortName)}</text>
            <text x="${(x + barW / 2).toFixed(1)}" y="${H - 14}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="8.8" fill="${isFlagged ? '#b91c1c' : '#71717a'}">${zText}</text>
          </g>
        `;
      })
      .join('');

    container.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Validator block share and fairness bar chart">
        ${grid}
        ${uniLine}
        ${bars}
        ${uniPill}
        <line x1="${pad.left}" y1="${pad.top + ih}" x2="${W - pad.right}" y2="${pad.top + ih}" stroke="#c9c4b8" stroke-width="1"/>
      </svg>
    `;
  }

  // ---------------------------------------------------------------------------
  // Animated Consensus Round Runner
  // ---------------------------------------------------------------------------

  function animateWaitRace(plan) {
    return new Promise((resolve) => {
      const winnerWait = plan.winnerBid ? plan.winnerBid.waitDurationMs : state.engine.targetBlockTimeMs;
      // Scale visual duration nicely by acceleration setting (1x vs 4x demo), capped so UI stays snappy
      const visualTotalMs = Math.max(
        450,
        Math.min(
          state.speedMultiplier === 1 ? 6500 : 1900,
          winnerWait / state.speedMultiplier
        )
      );

      state.liveBids.clear();
      for (const bid of plan.bids) {
        state.liveBids.set(bid.node.nodeAddress, {
          waitMs: bid.waitDurationMs,
          elapsedMs: 0,
          progress: 0,
          status: 'RACING',
          finalStatus: bid.status
        });
      }
      renderNodesTable();

      const start = performance.now();
      el['race-status'].classList.add('is-racing');
      el['race-status'].textContent =
        `Racing ${plan.bids.length} enclave timers (${state.speedMultiplier}× speed)…`;

      function step(now) {
        const t = Math.min(1, (now - start) / visualTotalMs);
        const simElapsed = t * winnerWait;

        for (const bid of plan.bids) {
          const entry = state.liveBids.get(bid.node.nodeAddress);
          if (!entry) continue;
          if (bid.status === 'REJECTED' && simElapsed >= bid.waitDurationMs) {
            entry.status = 'REJECTED';
            entry.progress = 100;
            entry.elapsedMs = bid.waitDurationMs;
          } else {
            entry.elapsedMs = Math.min(bid.waitDurationMs, simElapsed);
            entry.progress = Math.min(100, (entry.elapsedMs / Math.max(1, bid.waitDurationMs)) * 100);
          }

          // Smooth DOM-only update per frame (no full re-render flicker)
          const row = el['nodes-table-body'].querySelector(
            `[data-node-row="${CSS.escape(bid.node.nodeAddress)}"]`
          );
          if (row) {
            const fill = row.querySelector('[data-timer-fill]');
            const lbl = row.querySelector('[data-timer-label]');
            if (fill) {
              fill.style.width = `${entry.progress.toFixed(1)}%`;
              if (entry.status === 'REJECTED') fill.classList.add('is-rejected');
            }
            if (lbl) {
              if (entry.status === 'REJECTED') {
                lbl.textContent = 'REJECTED';
              } else {
                const rem = Math.max(0, entry.waitMs - entry.elapsedMs);
                lbl.textContent = `Waiting ${(rem / 1000).toFixed(2)}s`;
              }
            }
          }
        }

        if (t < 1) {
          requestAnimationFrame(step);
        } else {
          for (const bid of plan.bids) {
            const entry = state.liveBids.get(bid.node.nodeAddress);
            if (entry) {
              entry.status = bid.status;
              entry.elapsedMs = bid.status === 'WINNER' || bid.status === 'REJECTED' ? bid.waitDurationMs : winnerWait;
              entry.progress =
                bid.status === 'WINNER' || bid.status === 'REJECTED'
                  ? 100
                  : Math.min(100, (winnerWait / Math.max(1, bid.waitDurationMs)) * 100);
            }
          }
          el['race-status'].classList.remove('is-racing');
          resolve();
        }
      }

      requestAnimationFrame(step);
    });
  }

  async function runAnimatedRound(options = {}) {
    if (state.isMining) return null;
    setBusy(true);
    try {
      const plan = await state.engine.prepareConsensusRound(options);
      await animateWaitRace(plan);
      const result = await state.engine.commitConsensusRound(plan);
      state.selectedBlockIndex = result.block.block;
      el['race-status'].textContent =
        `Block #${result.block.block} won by ${result.winner.nodeAddress} (${fmtSec(result.cert.waitDurationMs)})`;
      await revalidateAndRender();
      return result;
    } catch (err) {
      el['race-status'].classList.remove('is-racing');
      el['race-status'].textContent = err.message;
      state.engine.logEvent('ALERT', 'ROUND_ERROR', err.message);
      renderSecurityLog();
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function runFastBlocks(count = 10) {
    if (state.isMining) return;
    stopAutoRun();
    setBusy(true);
    el['race-status'].classList.add('is-racing');
    el['race-status'].textContent = `Fast-mining ${count} PoET rounds…`;
    let minedCount = 0;
    try {
      for (let i = 0; i < count; i++) {
        const res = await state.engine.runConsensusRound();
        minedCount += 1;
        state.selectedBlockIndex = res.block.block;
        state.liveBids.clear();
        for (const bid of res.bids) {
          state.liveBids.set(bid.node.nodeAddress, {
            waitMs: bid.waitDurationMs,
            elapsedMs: bid.status === 'WINNER' || bid.status === 'REJECTED' ? bid.waitDurationMs : res.effectiveBlockTimeMs,
            progress: bid.status === 'WINNER' || bid.status === 'REJECTED' ? 100 : Math.min(100, (res.effectiveBlockTimeMs / Math.max(1, bid.waitDurationMs)) * 100),
            status: bid.status
          });
        }
      }
      el['race-status'].classList.remove('is-racing');
      el['race-status'].textContent = `Mined ${minedCount} fast rounds — height #${state.engine.chain.length - 1}`;
      await revalidateAndRender();
    } catch (err) {
      el['race-status'].classList.remove('is-racing');
      el['race-status'].textContent = err.message;
      state.engine.logEvent('ALERT', 'FAST_MINE_ERROR', err.message);
      await revalidateAndRender();
    } finally {
      setBusy(false);
    }
  }

  // ---------------------------------------------------------------------------
  // Event Binding
  // ---------------------------------------------------------------------------

  function bindEvents() {
    el['target-time-slider'].addEventListener('input', (e) => {
      state.engine.setTargetBlockTimeMs(Number(e.target.value) * 1000);
      renderFormulaBar();
      renderKPIs();
      renderCharts();
    });

    el['speed-1x'].addEventListener('click', () => {
      state.speedMultiplier = 1;
      el['speed-1x'].classList.add('is-active');
      el['speed-4x'].classList.remove('is-active');
    });

    el['speed-4x'].addEventListener('click', () => {
      state.speedMultiplier = 4;
      el['speed-4x'].classList.add('is-active');
      el['speed-1x'].classList.remove('is-active');
    });

    el['btn-mine-round'].addEventListener('click', () => runAnimatedRound());

    el['btn-auto-run'].addEventListener('click', async () => {
      if (state.autoRunning) {
        stopAutoRun();
        return;
      }
      if (state.engine.isTampered) return;
      state.autoRunning = true;
      el['btn-auto-run'].textContent = 'Pause Auto';
      el['btn-auto-run'].classList.add('btn-amber');
      if (!state.isMining) {
        await runAnimatedRound();
      }
      scheduleNextAutoRound();
    });

    el['btn-fast-10'].addEventListener('click', () => runFastBlocks(10));

    el['btn-reset'].addEventListener('click', async () => {
      stopAutoRun();
      state.liveBids.clear();
      state.expandedFields.clear();
      state.lastAttack1 = null;
      state.lastAttack2 = null;
      state.lastAttack3 = null;
      state.lastSybilResult = null;
      state.selectedBlockIndex = 0;
      const targetMs = Number(el['target-time-slider'].value) * 1000;
      await state.engine.init();
      state.engine.setTargetBlockTimeMs(targetMs);
      el['attack-1-result'].className = 'attack-result';
      el['attack-1-result'].textContent = 'Ready. No rogue bid tested yet.';
      el['attack-2-result'].className = 'attack-result';
      el['attack-2-result'].textContent = 'Ready. Select any mined block (#1+) or click Tamper Block to auto-mine and tamper.';
      el['attack-3-result'].className = 'attack-result';
      el['attack-3-result'].textContent = 'Ready. Monitors Sawtooth z-test: flagged when rounds ≥ 10 and z > 3.0.';
      el['race-status'].textContent = 'Network reset — Genesis anchored';
      await revalidateAndRender();
    });

    // Add Node form
    el['add-node-form'].addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = el['new-node-name'].value.trim();
      const hardwareModel = el['new-node-hardware'].value;
      if (!name) return;
      try {
        await state.engine.addNode(name, { hardwareModel });
        el['new-node-name'].value = '';
        await revalidateAndRender();
      } catch (err) {
        el['race-status'].textContent = err.message;
      }
    });

    // Node row actions (delegated)
    el['nodes-table-body'].addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      const addr = btn.dataset.addr;
      if (action === 'toggle') state.engine.toggleNodeActive(addr);
      else if (action === 'revoke') state.engine.revokeNode(addr);
      else if (action === 'restore') state.engine.restoreNode(addr);
      else if (action === 'remove') {
        state.engine.removeNode(addr);
        state.liveBids.delete(addr);
      }
      await revalidateAndRender();
    });

    // Queue transaction form
    el['tx-form'].addEventListener('submit', (e) => {
      e.preventDefault();
      try {
        state.engine.createTransaction(
          el['tx-from'].value,
          el['tx-to'].value,
          el['tx-amount'].value
        );
        renderMempoolAndBalances();
        renderSecurityLog();
      } catch (err) {
        el['race-status'].textContent = err.message;
      }
    });

    // Attack 1 — Unverified Rogue Hardware
    el['btn-attack-rogue'].addEventListener('click', async () => {
      if (state.isMining) return;
      stopAutoRun();
      const rogueAddr = 'rogue-cpu-eve';
      if (!state.engine.getNode(rogueAddr)) {
        await state.engine.addNode(rogueAddr, {
          hardwareModel: 'Unverified Commodity CPU',
          verified: false,
          isRogue: true
        });
      } else {
        const node = state.engine.getNode(rogueAddr);
        node.active = true;
        node.quarantined = false;
      }
      const res = await runAnimatedRound({ rogueAddress: rogueAddr, rogueWaitMs: 50 });
      if (res) {
        const rej = res.rejectedBids.find((b) => b.nodeAddress === rogueAddr);
        state.lastAttack1 = rej
          ? `BLOCKED ${rogueAddr} (forged 50 ms claim): ${rej.reason}. Genuine winner: ${res.winner.nodeAddress} (${fmtSec(res.cert.waitDurationMs)}).`
          : `Round finished. Winner: ${res.winner.nodeAddress}.`;
        renderSecurityLab();
      }
    });

    // Attack 2 — Block & Certificate Tampering
    el['btn-attack-tamper'].addEventListener('click', async () => {
      stopAutoRun();
      if (state.engine.chain.length < 2) {
        await runFastBlocks(1);
      }
      const targetIdx = Number(el['tamper-block-select'].value) || state.engine.chain.length - 1;
      try {
        state.engine.tamperBlock(targetIdx, 999999);
        state.selectedBlockIndex = targetIdx;
        await revalidateAndRender();
      } catch (err) {
        el['attack-2-result'].className = 'attack-result is-alert';
        el['attack-2-result'].textContent = err.message;
      }
    });

    el['btn-restore-chain'].addEventListener('click', async () => {
      state.engine.restoreValidChain();
      state.lastAttack2 = 'Chain restored to pristine snapshot. All blocks & WaitCertificates VALID.';
      await revalidateAndRender();
    });

    // Attack 3 — Compromised TEE (Rigged RNG 10×) + z-test
    el['btn-attack-rigged'].addEventListener('click', async () => {
      if (state.isMining || state.engine.isTampered) return;
      stopAutoRun();
      setBusy(true);
      const riggedAddr = 'rigged-sgx-mallory';
      try {
        let rigged = state.engine.getNode(riggedAddr);
        if (!rigged) {
          rigged = await state.engine.addNode(riggedAddr, {
            hardwareModel: 'Compromised TEE (Rigged RNG)',
            verified: true,
            compromised: true,
            timerBiasFactor: 0.1
          });
        } else {
          state.engine.restoreNode(riggedAddr);
          rigged.active = true;
          rigged.wins = 0;
          rigged.roundsParticipated = 0;
          rigged.expectedWins = 0;
          rigged.varianceSum = 0;
          rigged.lastZScore = 0;
        }

        el['race-status'].classList.add('is-racing');
        el['race-status'].textContent = 'Running 15 fast rounds against rigged SGX enclave…';

        let quarantinedAt = null;
        for (let r = 1; r <= 15; r++) {
          const res = await state.engine.runConsensusRound();
          state.selectedBlockIndex = res.block.block;
          if (!quarantinedAt && res.newlyQuarantined.some((q) => q.node.nodeAddress === riggedAddr)) {
            quarantinedAt = r;
          }
        }

        const zInfo = state.engine.evaluateZTest(rigged);
        if (rigged.quarantined) {
          state.lastAttack3 = {
            cls: 'is-blocked',
            text: `QUARANTINED ${riggedAddr}` +
              (quarantinedAt ? ` on round ${quarantinedAt}/15` : '') +
              `! z = ${zInfo.zScore.toFixed(2)} > 3.0 (${zInfo.wins} wins vs ${zInfo.expectedWins.toFixed(1)} expected over ${zInfo.totalRounds} rounds).`
          };
        } else {
          state.lastAttack3 = {
            cls: 'is-warn',
            text: `After 15 rounds: ${riggedAddr} won ${zInfo.wins}/${zInfo.totalRounds} (expected ${zInfo.expectedWins.toFixed(1)}), z = ${zInfo.zScore.toFixed(2)}. Run again or +10 Fast Blocks to push past z > 3.0.`
          };
        }

        el['race-status'].classList.remove('is-racing');
        el['race-status'].textContent = rigged.quarantined
          ? `Sawtooth z-test quarantined ${riggedAddr}!`
          : `Attack 3 complete — z = ${zInfo.zScore.toFixed(2)}`;
        await revalidateAndRender();
      } catch (err) {
        el['race-status'].classList.remove('is-racing');
        el['race-status'].textContent = err.message;
        renderSecurityLog();
      } finally {
        setBusy(false);
      }
    });

    // Attack 4 — Sybil Takeover Slider & Sweep
    el['sybil-slider'].addEventListener('input', () => renderSecurityLab());
    el['btn-attack-sybil'].addEventListener('click', () => {
      const share = Number(el['sybil-slider'].value) || 35;
      const res = state.engine.simulateHardwareTakeover(share, 100);
      state.lastSybilResult = res;
      state.engine.logEvent(
        res.majorityControlled ? 'ALERT' : 'INFO',
        'SYBIL_SWEEP',
        `Sybil simulation (${share}% attacker verified TEE share): attacker won ${res.attackerWins}/100 blocks (${res.attackerWinPct.toFixed(1)}%).`
      );
      renderSecurityLab();
      renderSecurityLog();
    });

    // Clear Security Log
    el['btn-clear-log'].addEventListener('click', () => {
      state.engine.securityLog = [];
      renderSecurityLog();
    });

    // Block Strip selection
    el['block-strip'].addEventListener('click', (e) => {
      const tile = e.target.closest('[data-block-index]');
      if (!tile) return;
      state.selectedBlockIndex = Number(tile.dataset.blockIndex);
      renderBlockStrip();
      renderInspector();
    });

    // Inspector inline Tamper / Restore button
    el['btn-inspector-tamper'].addEventListener('click', async () => {
      stopAutoRun();
      if (el['btn-inspector-tamper'].dataset.mode === 'restore') {
        state.engine.restoreValidChain();
        state.lastAttack2 = 'Chain restored from Explorer. All blocks & WaitCertificates VALID.';
      } else {
        try {
          state.engine.tamperBlock(state.selectedBlockIndex, 999999);
        } catch (err) {
          el['race-status'].textContent = err.message;
        }
      }
      await revalidateAndRender();
    });

    // Inspector expand/copy buttons (delegated)
    el['inspector-body'].addEventListener('click', async (e) => {
      const expandBtn = e.target.closest('[data-expand-field]');
      if (expandBtn) {
        const key = expandBtn.dataset.expandField;
        if (state.expandedFields.has(key)) state.expandedFields.delete(key);
        else state.expandedFields.add(key);
        renderInspector();
        return;
      }
      const copyBtn = e.target.closest('[data-copy-value]');
      if (copyBtn) {
        const val = copyBtn.dataset.copyValue;
        try {
          await navigator.clipboard.writeText(val);
          const orig = copyBtn.textContent;
          copyBtn.textContent = 'Copied';
          setTimeout(() => {
            copyBtn.textContent = orig;
          }, 1100);
        } catch (_err) {
          copyBtn.textContent = 'Error';
        }
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Bootstrap
  // ---------------------------------------------------------------------------

  async function boot() {
    for (const id of IDs) {
      el[id] = document.getElementById(id);
    }

    el['crypto-mode-badge'].textContent = cryptoModeLabel;
    if (!isSecureCrypto) {
      el['crypto-mode-badge'].classList.add('is-fallback');
      el['fallback-banner'].classList.remove('hidden');
    }

    state.engine = new PoETEngine({ targetBlockTimeMs: 5000 });
    await state.engine.init();
    bindEvents();
    await revalidateAndRender();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
