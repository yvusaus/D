document.addEventListener("DOMContentLoaded", function () {
    "use strict";

    function showAppToast(message, isWarning) {
        var container = document.querySelector(".app-toast-container");
        if (!container) {
            container = document.createElement("div");
            container.className = "toast-container position-fixed app-toast-container";
            document.body.appendChild(container);
        }

        var element = document.createElement("div");
        element.className = "toast app-toast" + (isWarning ? " app-toast-warning" : "");
        element.setAttribute("role", "status");
        element.setAttribute("aria-live", "polite");
        element.setAttribute("aria-atomic", "true");
        element.dataset.bsDelay = "4000";
        element.innerHTML = [
            '<div class="d-flex align-items-center gap-3">',
            '<span class="app-toast-icon" aria-hidden="true"><i class="bi"></i></span>',
            '<div class="toast-body flex-grow-1 p-0"></div>',
            '<button type="button" class="btn-close app-toast-close" data-bs-dismiss="toast" aria-label="关闭"></button>',
            "</div>"
        ].join("");
        element.querySelector(".bi").classList.add(isWarning ? "bi-exclamation-lg" : "bi-check-lg");
        element.querySelector(".toast-body").textContent = message;
        element.addEventListener("hidden.bs.toast", function () {
            element.remove();
        });
        container.appendChild(element);
        bootstrap.Toast.getOrCreateInstance(element).show();
    }

    document.querySelectorAll(".app-toast").forEach(function (element) {
        bootstrap.Toast.getOrCreateInstance(element).show();
    });

    document.querySelectorAll("[data-submit-on-change]").forEach(function (element) {
        element.addEventListener("change", function () {
            if (element.form) {
                element.form.requestSubmit();
            }
        });
    });

    document.querySelectorAll("[data-page-jump]").forEach(function (element) {
        element.addEventListener("keydown", function (event) {
            if (event.key === "Enter" && element.form) {
                event.preventDefault();
                element.form.requestSubmit();
            }
        });
    });

    document.querySelectorAll("[data-settings-tab]").forEach(function (element) {
        element.addEventListener("shown.bs.tab", function () {
            var url = new URL(window.location.href);
            url.searchParams.set("tab", element.dataset.settingsTab);
            window.history.replaceState({}, "", url.toString());
        });
    });

    var vmTableBody = document.getElementById("vm-table-body");
    if (vmTableBody) {
        var vmCount = document.getElementById("vm-count");
        var vmRefresh = document.getElementById("vm-refresh");

        function setVmLoading() {
            vmTableBody.setAttribute("aria-busy", "true");
            vmCount.textContent = "加载中";
            vmRefresh.disabled = true;
            vmTableBody.innerHTML = [
                '<tr><td colspan="6" class="empty-state">',
                '<span class="spinner-border spinner-border-sm me-2" aria-hidden="true"></span>',
                "正在加载 VM...",
                "</td></tr>"
            ].join("");
        }

        function setVmError(message) {
            vmTableBody.setAttribute("aria-busy", "false");
            vmCount.textContent = "加载失败";
            vmTableBody.innerHTML = [
                '<tr><td colspan="6" class="empty-state">',
                '<div class="text-danger mb-3"></div>',
                '<button class="btn btn-sm btn-warning" type="button" data-vm-retry>',
                '<i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 重试',
                "</button></td></tr>"
            ].join("");
            vmTableBody.querySelector(".text-danger").textContent = message;
        }

        function loadVms(forceRefresh) {
            setVmLoading();
            var vmListUrl = new URL(vmTableBody.dataset.vmListUrl, window.location.origin);
            if (forceRefresh) {
                vmListUrl.searchParams.set("refresh", "1");
            }
            return fetch(vmListUrl.toString(), {
                cache: "no-store",
                headers: {"Accept": "application/json"}
            }).then(function (response) {
                if (response.redirected) {
                    window.location.assign(response.url);
                    return null;
                }
                return response.json().then(function (payload) {
                    if (!response.ok) {
                        throw new Error(payload.error || "VM 列表加载失败，请稍后重试");
                    }
                    return payload;
                });
            }).then(function (payload) {
                if (!payload) {
                    return;
                }
                vmTableBody.innerHTML = payload.html;
                vmTableBody.setAttribute("aria-busy", "false");
                vmCount.textContent = payload.count + " 台";
                return payload;
            }).catch(function (error) {
                setVmError(error.message || "VM 列表加载失败，请稍后重试");
                return null;
            }).finally(function () {
                vmRefresh.disabled = false;
            });
        }

        function clearVmOperationFromUrl() {
            var currentUrl = new URL(window.location.href);
            currentUrl.searchParams.delete("operation_id");
            window.history.replaceState({}, "", currentUrl.toString());
        }

        function waitForVmOperation() {
            var operationUrl = vmTableBody.dataset.vmOperationUrl;
            if (!operationUrl) {
                return;
            }
            fetch(operationUrl, {
                cache: "no-store",
                headers: {"Accept": "application/json"}
            }).then(function (response) {
                if (response.redirected) {
                    window.location.assign(response.url);
                    return null;
                }
                if (response.status === 404) {
                    clearVmOperationFromUrl();
                    return null;
                }
                if (!response.ok) {
                    throw new Error("更换 IP 任务状态读取失败");
                }
                return response.json();
            }).then(function (payload) {
                if (!payload) {
                    return;
                }
                if (!payload.finished) {
                    window.setTimeout(waitForVmOperation, 1000);
                    return;
                }
                clearVmOperationFromUrl();
                if (payload.status === "成功") {
                    loadVms(true).then(function (listPayload) {
                        if (!listPayload) {
                            return null;
                        }
                        showAppToast("更换 IP 完成，VM 列表已刷新");
                    });
                }
            }).catch(function () {
                window.setTimeout(waitForVmOperation, 2000);
            });
        }

        vmRefresh.addEventListener("click", function () {
            loadVms(true);
        });
        vmTableBody.addEventListener("click", function (event) {
            if (event.target.closest("[data-vm-retry]")) {
                loadVms(false);
            }
        });
        loadVms(false).finally(waitForVmOperation);
    }

    var costContent = document.getElementById("cost-overview-content");
    if (costContent) {
        var costRefresh = document.getElementById("cost-refresh");
        var costChartElement = null;
        var costChartFrame = null;
        var svgNamespace = "http://www.w3.org/2000/svg";

        function createSvgElement(tagName, attributes, text) {
            var element = document.createElementNS(svgNamespace, tagName);
            Object.keys(attributes || {}).forEach(function (name) {
                element.setAttribute(name, attributes[name]);
            });
            if (text !== undefined) {
                element.textContent = text;
            }
            return element;
        }

        function renderCostLineChart(chart) {
            var points;
            try {
                points = JSON.parse(chart.dataset.chartPoints || "[]");
            } catch (error) {
                points = [];
            }
            if (!points.length) {
                chart.replaceChildren();
                return;
            }

            var chartContainer = chart.closest(".cost-line-chart-wrap");
            var chartWidth = Math.max(chartContainer.clientWidth, 280);
            var chartHeight = 220;
            var plotLeft = 54;
            var plotRight = 20;
            var plotTop = 16;
            var plotBottom = 174;
            var labelY = 207;
            var plotWidth = chartWidth - plotLeft - plotRight;
            var pointSpacing = plotWidth / Math.max(1, points.length - 1);
            var maxDateLabels = Math.max(2, Math.floor(plotWidth / 48) + 1);
            var visibleDateLabels = Math.min(points.length, maxDateLabels);
            var dateLabelIndexes = new Set();
            if (visibleDateLabels === 1) {
                dateLabelIndexes.add(0);
            } else {
                for (var labelIndex = 0; labelIndex < visibleDateLabels; labelIndex += 1) {
                    dateLabelIndexes.add(Math.round(
                        labelIndex * (points.length - 1) / (visibleDateLabels - 1)
                    ));
                }
            }
            var minCost = Number(chart.dataset.chartMin || 0);
            var maxCost = Number(chart.dataset.chartMax || 0);
            var zeroRatio = Number(chart.dataset.chartZeroRatio || 0.5);
            var currency = chart.dataset.chartCurrency || "";

            function pointX(index) {
                return points.length === 1
                    ? chartWidth / 2
                    : plotLeft + pointSpacing * index;
            }

            function pointY(ratio) {
                var normalized = Math.min(1, Math.max(0, Number(ratio)));
                return plotTop + normalized * (plotBottom - plotTop);
            }

            chart.style.width = Math.ceil(chartWidth) + "px";
            chart.setAttribute("viewBox", "0 0 " + chartWidth + " " + chartHeight);
            chart.replaceChildren();

            [plotTop, plotBottom].forEach(function (y) {
                chart.appendChild(createSvgElement("line", {
                    "class": "cost-chart-grid-line",
                    "x1": plotLeft,
                    "x2": chartWidth - plotRight,
                    "y1": y,
                    "y2": y
                }));
            });

            var zeroY = pointY(zeroRatio);
            chart.appendChild(createSvgElement("line", {
                "class": "cost-chart-grid-line cost-chart-zero-line",
                "x1": plotLeft,
                "x2": chartWidth - plotRight,
                "y1": zeroY,
                "y2": zeroY
            }));

            if (maxCost === minCost) {
                chart.appendChild(createSvgElement("text", {
                    "class": "cost-chart-axis-label",
                    "x": 4,
                    "y": zeroY + 4
                }, maxCost.toFixed(2)));
            } else {
                chart.appendChild(createSvgElement("text", {
                    "class": "cost-chart-axis-label",
                    "x": 4,
                    "y": plotTop + 4
                }, maxCost.toFixed(2)));
                chart.appendChild(createSvgElement("text", {
                    "class": "cost-chart-axis-label",
                    "x": 4,
                    "y": plotBottom + 4
                }, minCost.toFixed(2)));
            }

            var coordinates = points.map(function (point, index) {
                return pointX(index) + "," + pointY(point.chart_ratio);
            });
            chart.appendChild(createSvgElement("polyline", {
                "class": "cost-chart-line",
                "points": coordinates.join(" ")
            }));

            points.forEach(function (point, index) {
                var x = pointX(index);
                var y = pointY(point.chart_ratio);
                var amount = Number(point.cost || 0).toFixed(2);
                var pointLabel = point.date + "：" + amount + " " + currency;
                var circle = createSvgElement("circle", {
                    "class": "cost-chart-point",
                    "cx": x,
                    "cy": y,
                    "r": 4,
                    "tabindex": 0,
                    "aria-label": pointLabel
                });
                circle.appendChild(createSvgElement("title", {}, pointLabel));
                chart.appendChild(circle);
                if (dateLabelIndexes.has(index)) {
                    chart.appendChild(createSvgElement("text", {
                        "class": "cost-chart-date-label",
                        "x": x,
                        "y": labelY
                    }, point.date.slice(5)));
                }
            });
        }

        function initializeCostChart() {
            costChartElement = costContent.querySelector("[data-cost-line-chart]");
            if (costChartElement) {
                renderCostLineChart(costChartElement);
            }
        }

        function setCostLoading() {
            costChartElement = null;
            costContent.setAttribute("aria-busy", "true");
            costRefresh.disabled = true;
            costContent.innerHTML = [
                '<div class="cost-loading-state">',
                '<span class="spinner-border spinner-border-sm" aria-hidden="true"></span>',
                "正在加载费用数据...",
                "</div>"
            ].join("");
        }

        function setCostError(message, retryAfter) {
            costChartElement = null;
            costContent.setAttribute("aria-busy", "false");
            costContent.innerHTML = [
                '<div class="cost-error-state">',
                '<i class="bi bi-exclamation-circle" aria-hidden="true"></i>',
                '<div class="text-danger"></div>',
                '<button class="btn btn-sm btn-warning" type="button" data-cost-retry>',
                '<i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 重试',
                "</button></div>"
            ].join("");
            var errorMessage = costContent.querySelector(".text-danger");
            errorMessage.textContent = message;
            if (retryAfter > 0) {
                var retryButton = costContent.querySelector("[data-cost-retry]");
                var retryDeadline = Date.now() + retryAfter * 1000;
                retryButton.disabled = true;
                costRefresh.disabled = true;

                function updateRetryButton() {
                    var seconds = Math.max(
                        0,
                        Math.ceil((retryDeadline - Date.now()) / 1000)
                    );
                    if (seconds <= 0) {
                        errorMessage.textContent = "Azure 费用接口限流已解除，可以重新尝试";
                        retryButton.textContent = "重试";
                        retryButton.disabled = false;
                        costRefresh.disabled = false;
                        return;
                    }
                    errorMessage.textContent = (
                        "Azure 费用接口正在限流，请在 " + seconds + " 秒后重试"
                    );
                    retryButton.textContent = seconds + " 秒后可重试";
                    window.setTimeout(updateRetryButton, 1000);
                }

                updateRetryButton();
            }
        }

        function loadCosts(forceRefresh) {
            setCostLoading();
            var rateLimited = false;
            var url = new URL(costContent.dataset.costUrl, window.location.href);
            if (forceRefresh) {
                url.searchParams.set("refresh", "1");
            }
            fetch(url.toString(), {
                headers: {"Accept": "application/json"}
            }).then(function (response) {
                if (response.redirected) {
                    window.location.assign(response.url);
                    return null;
                }
                return response.json().then(function (payload) {
                    if (!response.ok) {
                        var requestError = new Error(payload.error || "费用数据加载失败，请稍后重试");
                        requestError.retryAfter = Number(payload.retry_after || 0);
                        throw requestError;
                    }
                    return payload;
                });
            }).then(function (payload) {
                if (!payload) {
                    return;
                }
                costContent.innerHTML = payload.html;
                costContent.setAttribute("aria-busy", "false");
                initializeCostChart();
            }).catch(function (error) {
                rateLimited = error.retryAfter > 0;
                setCostError(
                    error.message || "费用数据加载失败，请稍后重试",
                    error.retryAfter || 0
                );
            }).finally(function () {
                if (!rateLimited) {
                    costRefresh.disabled = false;
                }
            });
        }

        costRefresh.addEventListener("click", function () {
            loadCosts(true);
        });
        costContent.addEventListener("click", function (event) {
            if (event.target.closest("[data-cost-retry]")) {
                loadCosts(true);
            }
        });
        window.addEventListener("resize", function () {
            if (!costChartElement || !costChartElement.isConnected) {
                return;
            }
            if (costChartFrame) {
                window.cancelAnimationFrame(costChartFrame);
            }
            costChartFrame = window.requestAnimationFrame(function () {
                renderCostLineChart(costChartElement);
                costChartFrame = null;
            });
        });
        loadCosts(false);
    }

    document.querySelectorAll(".account-name-cell").forEach(function (cell) {
        var nameText = cell.querySelector(".account-name-text");
        var renameBtn = cell.querySelector(".account-rename-btn");
        var renameForm = cell.querySelector(".account-rename-form");
        if (!nameText || !renameBtn || !renameForm) {
            return;
        }
        var renameInput = renameForm.querySelector(".account-rename-input");
        var cancelBtn = renameForm.querySelector(".account-rename-cancel");
        renameBtn.addEventListener("click", function () {
            nameText.classList.add("d-none");
            renameBtn.classList.add("d-none");
            renameForm.classList.remove("d-none");
            renameInput.focus();
            renameInput.select();
        });
        cancelBtn.addEventListener("click", function () {
            renameInput.value = nameText.textContent;
            renameForm.classList.add("d-none");
            nameText.classList.remove("d-none");
            renameBtn.classList.remove("d-none");
        });
    });

    var accountModal = document.getElementById("account-modal");
    if (accountModal) {
        var accountForm = document.getElementById("account-form");
        var accountTitle = document.getElementById("account-modal-title");
        var accountSecret = accountForm.querySelector('[name="client_secret"]');
        var accountSecretHint = document.getElementById("account-secret-hint");
        var accountErrors = document.getElementById("account-modal-errors");

        accountModal.addEventListener("show.bs.modal", function (event) {
            var trigger = event.relatedTarget;
            if (!trigger) {
                return;
            }

            var editMode = trigger.dataset.accountMode === "edit";
            accountTitle.textContent = editMode ? "编辑 Azure 账号" : "添加 Azure 账号";
            accountForm.action = trigger.dataset.action;
            accountForm.querySelector('[name="page"]').value = trigger.dataset.page || "1";
            accountForm.querySelector('[name="per_page"]').value = trigger.dataset.pageSize || "10";
            accountForm.querySelector('[name="account"]').value = trigger.dataset.account || "";
            accountForm.querySelector('[name="email"]').value = trigger.dataset.email || "";
            accountForm.querySelector('[name="client_id"]').value = trigger.dataset.clientId || "";
            accountForm.querySelector('[name="tenant_id"]').value = trigger.dataset.tenantId || "";
            accountForm.querySelector('[name="subscription_id"]').value = trigger.dataset.subscriptionId || "";
            var accountProxy = accountForm.querySelector('[name="proxy_id"]');
            if (accountProxy) {
                accountProxy.value = trigger.dataset.proxyId || "";
            }
            accountSecret.value = "";
            accountSecret.required = false;
            var azurePassword = accountForm.querySelector('[name="azure_password"]');
            if (azurePassword) { azurePassword.value = ""; }
            accountSecretHint.textContent = editMode ? "留空时保留现有password" : "保存前会验证 Azure 身份与订阅访问权限";
            if (accountErrors) {
                accountErrors.classList.add("d-none");
            }
        });

        var extractBox = document.getElementById("account-extract");
        var extractHint = document.getElementById("account-extract-hint");
        var extractFill = document.getElementById("account-extract-fill");
        if (extractBox && extractFill) {
            extractFill.addEventListener("click", function () {
                var parsed = window.parseExtractedCredential(extractBox.value);
                if (!parsed.ok) {
                    extractHint.textContent = parsed.error;
                    return;
                }
                accountForm.querySelector('[name="client_id"]').value = parsed.client_id;
                accountForm.querySelector('[name="tenant_id"]').value = parsed.tenant_id;
                accountSecret.value = parsed.client_secret;
                var subscriptionField = accountForm.querySelector('[name="subscription_id"]');
                if (subscriptionField) { subscriptionField.value = ""; }
                extractBox.value = "";
                extractHint.textContent = "已自动填入 appId、password、tenant，sub_id 保存时自动查询。";
            });
        }
        function copyTextFallback(text, done) {
            var area = document.createElement("textarea");
            area.value = text;
            area.setAttribute("readonly", "");
            area.style.position = "fixed";
            area.style.top = "0";
            area.style.opacity = "0.01"; area.style.zIndex = "9999";
            (document.querySelector(".modal.show .modal-body") || document.body).appendChild(area);
            area.focus();
            area.select();
            area.setSelectionRange(0, text.length);
            var ok = false;
            try { ok = document.execCommand("copy"); } catch (e) {}
            document.body.removeChild(area);
            if (ok) { done(); } else { window.prompt("长按复制下面内容", text); }
        }
        var extractCopy = document.getElementById("account-extract-copy");
        var extractCommand = document.getElementById("account-extract-command");
        if (extractCopy && extractCommand) {
            extractCopy.addEventListener("click", function () {
                var text = extractCommand.textContent.trim();
                function done() {
                    extractCopy.textContent = "已复制 ✓";
                    setTimeout(function () { extractCopy.textContent = "复制提取命令"; }, 1600);
                }
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(text).then(done).catch(function () { copyTextFallback(text, done); });
                } else {
                    copyTextFallback(text, done);
                }
            });
        }

        accountModal.addEventListener("hidden.bs.modal", function () {
            if (accountModal.dataset.listUrl) {
                window.history.replaceState({}, "", accountModal.dataset.listUrl);
            }
        });

        if (accountModal.dataset.open === "true") {
            bootstrap.Modal.getOrCreateInstance(accountModal).show();
        }
    }


    var proxyModal = document.getElementById("proxy-modal");
    if (proxyModal) {
        var proxyForm = document.getElementById("proxy-form");
        var proxyTitle = document.getElementById("proxy-modal-title");
        var proxyErrors = document.getElementById("proxy-modal-errors");
        var proxyPasswordHint = document.getElementById("proxy-password-hint");
        var proxyClearRow = document.getElementById("proxy-clear-password-row");

        proxyModal.addEventListener("show.bs.modal", function (event) {
            var trigger = event.relatedTarget;
            if (!trigger) {
                return;
            }
            var editMode = trigger.dataset.proxyMode === "edit";
            proxyTitle.textContent = editMode ? "编辑代理" : "添加代理";
            proxyForm.action = trigger.dataset.action;
            proxyForm.querySelector('[name="name"]').value = trigger.dataset.name || "";
            proxyForm.querySelector('[name="scheme"]').value = trigger.dataset.scheme || "socks5";
            proxyForm.querySelector('[name="host"]').value = trigger.dataset.host || "";
            proxyForm.querySelector('[name="port"]').value = trigger.dataset.port || "";
            proxyForm.querySelector('[name="username"]').value = trigger.dataset.username || "";
            proxyForm.querySelector('[name="password"]').value = "";
            var clearBox = proxyForm.querySelector('[name="clear_password"]');
            if (clearBox) {
                clearBox.checked = false;
            }
            var hasPassword = trigger.dataset.hasPassword === "true";
            if (proxyPasswordHint) {
                proxyPasswordHint.textContent = hasPassword ? "已设置密码，留空保留原密码" : "密码加密保存，页面不回显";
            }
            if (proxyClearRow) {
                proxyClearRow.hidden = !hasPassword;
            }
            if (proxyErrors) {
                proxyErrors.classList.add("d-none");
            }
        });

        proxyModal.addEventListener("hidden.bs.modal", function () {
            if (proxyModal.dataset.listUrl) {
                window.history.replaceState({}, "", proxyModal.dataset.listUrl);
            }
        });

        if (proxyModal.dataset.open === "true") {
            bootstrap.Modal.getOrCreateInstance(proxyModal).show();
        }
    }

    var confirmModal = document.getElementById("confirm-action-modal");
    if (confirmModal) {
        confirmModal.addEventListener("show.bs.modal", function (event) {
            var trigger = event.relatedTarget;
            var sourceForm = trigger ? trigger.closest("form") : null;
            if (!trigger || !sourceForm) {
                event.preventDefault();
                return;
            }

            var targetForm = document.getElementById("confirm-action-form");
            var fields = document.getElementById("confirm-action-fields");
            targetForm.action = sourceForm.action;
            fields.replaceChildren();
            sourceForm.querySelectorAll('input[type="hidden"]').forEach(function (input) {
                fields.appendChild(input.cloneNode(true));
            });
            document.getElementById("confirm-action-title").textContent = trigger.dataset.confirmTitle || "确认操作";
            document.getElementById("confirm-action-body").textContent = trigger.dataset.confirmBody || "确定继续执行此操作？";
            document.getElementById("confirm-action-submit").className = "btn " + (trigger.dataset.confirmClass || "btn-danger");
        });
    }

    var taskDetailModal = document.getElementById("task-detail-modal");
    if (taskDetailModal) {
        var copyRow = document.getElementById("task-detail-copy-row");
        var copyIp = document.getElementById("task-detail-copy-ip");
        var copyIp6 = document.getElementById("task-detail-copy-ip6");
        var copyPassword = document.getElementById("task-detail-copy-password");
        function bindCopy(button, label) {
            if (!button) { return; }
            button.addEventListener("click", function () {
                var text = button.dataset.copyText || "";
                if (!text) { return; }
                function done() {
                    button.textContent = "已复制 ✓";
                    setTimeout(function () { button.textContent = label; }, 1600);
                }
                if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(text).then(done).catch(function () { window.prompt("长按复制下面内容", text); });
                } else {
                    window.prompt("长按复制下面内容", text);
                }
            });
        }
        bindCopy(copyIp, "复制 IP");
        bindCopy(copyIp6, "复制 IPv6");
        bindCopy(copyPassword, "复制密码");
        taskDetailModal.addEventListener("show.bs.modal", function (event) {
            var trigger = event.relatedTarget;
            if (!trigger || trigger.disabled) {
                event.preventDefault();
                return;
            }
            var detail = trigger.dataset.taskDetail || "暂无任务详情";
            document.getElementById("task-detail-content").textContent = detail;
            var match = detail.match(/用户名\s*([^，,\s]+)[，,]\s*密码\s*([^\s（(]+)/);
            if (match && copyRow) {
                var ipMatch = detail.match(/公网 IPv4：\s*([^\s]+)/) || detail.match(/公网 IP：\s*([^\s]+)/);
                var ip6Match = detail.match(/公网 IPv6：\s*([^\s]+)/);
                if (ipMatch && copyIp) {
                    copyIp.dataset.copyText = ipMatch[1];
                    copyIp.classList.remove("d-none");
                } else if (copyIp) {
                    copyIp.classList.add("d-none");
                }
                if (ip6Match && copyIp6) {
                    copyIp6.dataset.copyText = ip6Match[1];
                    copyIp6.classList.remove("d-none");
                } else if (copyIp6) {
                    copyIp6.classList.add("d-none");
                }
                copyPassword.dataset.copyText = match[2];
                copyRow.classList.remove("d-none");
                copyRow.classList.add("d-flex");
            } else if (copyRow) {
                copyRow.classList.add("d-none");
                copyRow.classList.remove("d-flex");
            }
        });
    }
});
