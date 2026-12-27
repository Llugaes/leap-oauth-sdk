"use strict";

const $ = selector => document.querySelector(selector);
const state = {
  data: null, tab: "central", app: "", selection: null, busy: false,
  request: 0, search: 0, timer: 0, notice: 0, editing: false, draft: null
};
const actions = {
  "add-owner": "添加 Owner", "add-dev": "添加 Dev",
  "remove-owner": "移除 Owner", "remove-dev": "移除 Dev",
  "exclude-dev": "排除 Dev", "inherit-dev": "恢复继承"
};
const tabs = {
  central: ["中央名单", "中央 Owner 适用于所有接入业务。Dev 默认继承，各业务可单独调整。"],
  app: ["业务例外", "在所选业务中追加角色、排除 Dev 或恢复继承。业务内部独立授权由原后台管理。"],
  log: ["变更记录", "最近 100 次名单变更，时间按当前设备时区显示。"]
};
const empty = {owners: [], developers: [], exclude_developers: []};

function el(tag, value, css) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (css) node.className = css;
  return node;
}
function message(id, text = "") {
  $(id).textContent = text;
  $(id).hidden = !text;
}
function toast(text) {
  clearTimeout(state.notice);
  message("#toast", text);
  state.notice = setTimeout(() => message("#toast"), 3500);
}
function label(person) {
  return person.name || person.account || "历史成员 " + person.key.slice(0, 10);
}
function member(person, details = false) {
  const line = el("div", undefined, "person");
  const initial = Array.from(label(person))[0].toUpperCase();
  const info = el("div");
  info.append(el("strong", label(person)));
  const account = person.account || person.key;
  if (person.email) info.append(el("small", person.email));
  if (details || !person.email) info.append(el("small", account));
  if (details && person.departments?.length) info.append(el("small", person.departments.join(" / ")));
  line.append(el("span", initial, "avatar c" + (parseInt(person.key[0], 16) % 4)), info);
  return line;
}
function errorText(status, data) {
  if (typeof data.detail === "string") return data.detail;
  if (status === 401) return "请登录后管理名单。";
  if (status === 403) return "没有操作权限或人员信息已变化，请重新核对。";
  if (status === 422) return "请检查输入后重试。";
  return "暂时无法完成请求，请稍后重试。";
}
async function api(path, body) {
  const options = body ? {
    method: "POST", headers: {"X-Role-Console": "1", "Content-Type": "application/json"},
    body: JSON.stringify(body)
  } : {};
  const response = await fetch("/api/" + path, {...options, cache: "no-store", redirect: "error"});
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(errorText(response.status, payload));
    error.status = response.status;
    throw error;
  }
  return payload;
}
function sessionError(error) {
  state.data = null;
  $("#editor").close();
  $("#workspace").hidden = true;
  $("nav").hidden = true;
  $("#account").hidden = error.status !== 403;
  $("#username").textContent = "";
  $("#entry").hidden = false;
  $("#message").textContent = error.message;
  $("#entry a").hidden = error.status !== 401;
  $("#retry").hidden = error.status === 401;
}
async function reload() {
  const id = ++state.request;
  clearTimeout(state.timer);
  try {
    const data = await api("roster");
    if (id !== state.request) return;
    state.data = data;
    if (!data.central && state.tab === "central") state.tab = "app";
    const selector = $("#application");
    selector.replaceChildren(...Object.entries(data.applications).map(([name, title]) => new Option(title, name)));
    if (Object.hasOwn(data.applications, state.app)) selector.value = state.app;
    state.app = selector.value;
    $("#entry").hidden = true;
    $("nav").hidden = $("#workspace").hidden = $("#account").hidden = false;
    $("#username").textContent = label(data.me);
    $('[data-tab="central"]').hidden = !data.central;
    const status = {published: "已发布", retry: "发布重试中", pending: "正在发布"};
    $("#status").textContent = "版本 " + data.revision + " · " + status[data.publication];
    $("#status").classList.toggle("busy", data.publication !== "published");
    message("#error", data.publication === "retry" ? "变更已保存，分发尚未完成。服务会自动重试。" : "");
    render();
    if (data.publication !== "published") {
      state.timer = setTimeout(reload, data.publication === "retry" ? 10000 : 1600);
    }
    return data;
  } catch (error) {
    if (id !== state.request) return;
    if (!state.data || [401, 403].includes(error.status)) sessionError(error);
    else message("#error", "暂时无法刷新，当前显示上次读取的名单。");
  }
}

function membership(key) {
  const data = state.data;
  const rules = data.rules;
  const local = state.tab === "app" ? rules.apps[state.app] || empty : empty;
  return {
    platform: data.platform_owner && key === data.me.key,
    owner: rules.owners.includes(key), dev: rules.developers.includes(key),
    localOwner: local.owners.includes(key), localDev: local.developers.includes(key),
    excluded: local.exclude_developers.includes(key)
  };
}
function roles(m) {
  const items = [];
  if (m.platform) items.push(["Owner", "平台"]);
  if (m.owner) items.push(["Owner", "中央"]);
  if (m.localOwner) items.push(["Owner", "业务追加"]);
  if (m.excluded) items.push(["已排除 Dev", "业务例外"]);
  else if (m.localDev) items.push(["Dev", "业务追加"]);
  else if (m.dev) items.push(["Dev", state.tab === "app" ? "中央继承" : "中央"]);
  return items;
}
function options(m, editing) {
  const choices = [];
  if (!editing) {
    if (state.tab === "central") {
      if (!m.owner && !m.platform) choices.push("add-owner");
      if (!m.dev) choices.push("add-dev");
    } else {
      if (!m.localOwner && !m.owner && !m.platform) choices.push("add-owner");
      if (!m.localDev) choices.push("add-dev");
      if (m.dev && !m.excluded) choices.push("exclude-dev");
    }
  } else if (state.tab === "central") {
    if (m.owner) choices.push("remove-owner");
    if (m.dev) choices.push("remove-dev");
  } else {
    if (m.localOwner) choices.push("remove-owner");
    if (m.excluded || m.localDev) choices.push("inherit-dev");
    if (m.dev && !m.excluded) choices.push("exclude-dev");
  }
  return choices;
}
function table(headers, style) {
  const t = el("table", undefined, style);
  const head = t.createTHead().insertRow();
  for (const title of headers) head.append(el("th", title));
  $("#table").replaceChildren(t);
  return t.createTBody();
}
function renderMembers(query) {
  const data = state.data;
  const business = state.tab === "app";
  const local = business ? data.rules.apps[state.app] || empty : empty;
  const keys = new Set([
    ...(data.platform_owner ? [data.me.key] : []),
    ...data.rules.owners, ...local.owners, ...data.rules.developers, ...local.developers,
    ...local.exclude_developers
  ]);
  const body = table(["成员", "角色与来源", "账号", "操作"], "members");
  for (const key of keys) {
    const person = key === data.me.key ? data.me : data.people[key];
    const m = membership(key);
    const items = roles(m);
    if (!matches(person, query)) continue;
    const filter = $("#role").value;
    if (filter !== "all" && !items.some(([role]) => role.toLowerCase().includes(filter))) continue;
    const row = body.insertRow();
    row.insertCell().append(member(person));
    const tags = el("div", undefined, "tags");
    for (const [role, source] of items) {
      const style = role === "Owner" ? "owner" : role === "Dev" ? "dev" : "excluded";
      tags.append(el("span", source + " " + role, "tag " + style));
    }
    row.insertCell().append(tags);
    row.insertCell().append(el("small", person.account || key));
    const cell = row.insertCell();
    if (options(m, true).length) {
      const button = el("button", "管理", "link");
      button.setAttribute("aria-label", "管理 " + label(person));
      button.onclick = () => openEditor(person);
      cell.append(button);
    } else cell.append(el("small", m.platform ? "平台维护" : "中央维护"));
  }
  if (!body.rows.length) $("#table").replaceChildren(el("p", keys.size ? "没有符合筛选条件的成员" : "当前名单为空", "empty"));
  const count = business ? new Set([...local.owners, ...local.developers, ...local.exclude_developers]).size : 0;
  $("#summary").textContent = "显示 " + body.rows.length + " / " + keys.size + " 位成员" +
    (business ? " · " + count + " 人有业务例外" : "");
}
function matches(person, query) {
  return [person.name, person.email, person.account, person.key].some(value => value?.toLowerCase().includes(query));
}
function renderEvents(query) {
  const body = table(["时间", "成员", "操作", "范围", "操作人"], "events");
  for (const entry of state.data.events) {
    if (!matches(entry.person, query) && !matches(entry.actor, query)) continue;
    const row = body.insertRow();
    row.insertCell().textContent = new Date(entry.at * 1000).toLocaleString("zh-CN", {hour12: false});
    row.insertCell().append(member(entry.person));
    row.insertCell().textContent = actions[entry.action];
    row.insertCell().textContent = state.data.applications[entry.scope] || "中央名单";
    row.insertCell().textContent = label(entry.actor);
  }
  if (!body.rows.length) $("#table").replaceChildren(el("p", "暂无匹配的记录", "empty"));
  $("#summary").textContent = "显示 " + body.rows.length + " 条变更";
}
function render() {
  if (!state.data) return;
  const tab = state.tab;
  for (const button of document.querySelectorAll("nav button")) {
    if (tab === button.dataset.tab) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  $("#title").textContent = tabs[tab][0];
  $("#hint").textContent = tabs[tab][1];
  $("#application").hidden = tab !== "app";
  $("#add").hidden = $("#role").hidden = tab === "log";
  $("#add").textContent = tab === "app" ? "设置例外" : "添加成员";
  const query = $("#filter").value.toLowerCase().trim();
  if (tab === "log") renderEvents(query);
  else renderMembers(query);
}

function openEditor(person) {
  message("#toast");
  state.editing = Boolean(person);
  state.draft = {
    revision: state.data.revision, operator: state.data.me.key,
    scope: state.tab === "central" ? "central" : state.app
  };
  $("#editorTitle").textContent = (person ? "管理成员" : $("#add").textContent) + " · " +
    (state.tab === "app" ? state.data.applications[state.app] : "中央名单");
  $("#query").value = "";
  message("#problem");
  if (person) selectPerson(person);
  else picker();
  $("#editor").showModal();
  if (person) $("#action").focus();
  else $("#query").focus();
}
function picker() {
  state.selection = null;
  $("#choice").hidden = $("#again").hidden = true;
  $("#picker").hidden = false;
  $("#confirm").disabled = true;
  $("#confirm").textContent = "确认添加";
  $("#confirm").classList.remove("danger");
  $("#query").focus();
  message("#problem");
  search();
}
function selectPerson(person) {
  ++state.search;
  state.selection = person;
  $("#picker").hidden = true;
  $("#choice").hidden = false;
  $("#again").hidden = state.editing;
  $("#selected").replaceChildren(member(person, true));
  const choices = options(membership(person.key), state.editing);
  $("#action").replaceChildren(...choices.map(key => new Option(actions[key], key)));
  updateImpact();
  $("#action").focus();
}
function updateImpact() {
  const action = $("#action").value;
  const m = membership(state.selection.key);
  const app = state.tab === "app" ? state.data.applications[state.app] : "";
  const impact = {
    "add-owner": app ? "仅在 " + app + " 追加 Owner。" : "此人将拥有所有接入业务的 Owner 资格。名单管理权单独配置。",
    "remove-owner": app ? "只移除此业务追加的 Owner。平台和中央授权仍然有效。" : "移除所有业务继承的这份 Owner 授权。平台及业务独立授权仍然有效。",
    "add-dev": app ? "在 " + app + " 独立授予 Dev，清除之前的排除设置。" : "各业务将默认继承 Dev，已有排除设置继续生效。",
    "remove-dev": "移除各业务继承的 Dev。业务独立授予的 Dev 继续生效。",
    "exclude-dev": "仅在 " + app + " 排除继承的 Dev，并清除本页追加的 Dev。",
    "inherit-dev": "清除此处设置的 Dev 例外。" + (m.dev ? "恢复继承中央 Dev。" : "当前此人不在中央 Dev 名单中。")
  };
  $("#actionLabel").textContent = state.editing ? "变更操作" : "授予角色";
  $("#impact").textContent = impact[action] || "该成员已具备可添加的角色。";
  $("#confirm").textContent = action ? "确认" + actions[action] : "确认添加";
  $("#confirm").disabled = !action;
  $("#confirm").classList.toggle("danger", /^(remove|exclude)/.test(action));
}
let searchTimer;
function search() {
  const seq = ++state.search;
  clearTimeout(searchTimer);
  const query = $("#query").value.trim();
  const list = $("#results");
  list.replaceChildren(el("p", query ? "正在搜索…" : "输入关键词搜索在职成员。", "empty"));
  if (!query) return;
  if (Array.from(query).length < 2) {
    list.replaceChildren(el("p", "请至少输入两个字符。", "empty"));
    return;
  }
  searchTimer = setTimeout(async () => {
    try {
      const people = await api("people", {query});
      if (seq !== state.search) return;
      list.replaceChildren();
      for (const person of people) {
        const button = el("button");
        button.append(member(person, true));
        button.onclick = () => selectPerson(person);
        list.append(button);
      }
      if (!people.length) list.append(el("p", "未找到匹配的在职成员", "empty"));
    } catch (error) {
      if (seq !== state.search) return;
      if (error.status === 401) sessionError(error);
      else list.replaceChildren(el("p", error.message, "empty"));
    }
  }, 250);
}
async function commit() {
  if (state.busy || !state.selection) return;
  const selected = state.selection;
  const change = {
    ...state.draft, key: selected.key, action: $("#action").value
  };
  if (change.action.startsWith("add-")) {
    change.account = selected.account;
    change.fingerprint = selected.fingerprint;
  }
  state.busy = true;
  message("#problem");
  const controls = document.querySelectorAll("dialog button, dialog select");
  for (const control of controls) control.disabled = true;
  try {
    const saved = await api("changes", change);
    $("#editor").close();
    const fresh = await reload();
    if (fresh && fresh.revision >= saved.revision) {
      toast("已保存 · " + label(selected) + " · " + actions[change.action]);
    } else toast("已保存，请刷新核对变更");
  } catch (error) {
    if (error.status === 401) sessionError(error);
    else if (error.status === 409) {
      $("#editor").close();
      await reload();
      message("#error", error.message);
    } else message("#problem", error.status ? error.message : "未收到保存回执，请关闭后刷新核对。");
  } finally {
    state.busy = false;
    for (const control of controls) control.disabled = false;
  }
}
for (const button of document.querySelectorAll("nav button")) {
  button.onclick = () => {
    message("#toast");
    state.tab = button.dataset.tab;
    $("#filter").value = "";
    $("#role").value = "all";
    render();
  };
}
$("#application").onchange = event => { message("#toast"); state.app = event.target.value; render(); };
$("#refresh").onclick = $("#retry").onclick = reload;
$("#filter").oninput = $("#role").onchange = render;
$("#add").onclick = () => openEditor(null);
$("#query").oninput = search;
$("#again").onclick = picker;
$("#action").onchange = updateImpact;
$("#cancel").onclick = $("#close").onclick = () => $("#editor").close();
$("#editor").oncancel = event => { if (state.busy) event.preventDefault(); };
$("#editor").onclose = () => { ++state.search; clearTimeout(searchTimer); };
$("#confirm").onclick = commit;
reload();
