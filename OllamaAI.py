# -*- coding: utf-8 -*-
from burp import IBurpExtender, IContextMenuFactory, ITab
from java.io import PrintWriter
import javax.swing as swing
import javax.swing.table as table
import javax.swing.border as border
from java.awt import BorderLayout
from java.text import SimpleDateFormat
from java.util import Date
from threading import Thread
import time
import re
import json
import urllib2
import os

class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("AI Phi3 Mini Scanner")

        self.stdout = PrintWriter(callbacks.getStdout(), True)
        self.stderr = PrintWriter(callbacks.getStderr(), True)

        self.ollama_url = "http://127.0.0.1:11434/api/generate"
        self.reported = set()
        self.ai_payloads = {}

        # Default payloads
        self.DEFAULT_PAYLOADS = {
            'SQL Injection': [
                "' OR 1=1--", "' UNION SELECT NULL--", "' AND SLEEP(5)--",
                "admin'--", "' OR 'a'='a"
            ],
            'XSS': [
                "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>",
                "<svg/onload=alert(1)>", "'><script>alert(1)</script>"
            ],
            'Command Injection': [
                ";id", "&& whoami", "| cat /etc/passwd", "`id`"
            ]
        }

        self.SQL_ERRORS = [
            "SQL syntax", "mysql_", "ODBC", "Unclosed quotation mark",
            "Microsoft OLE DB", "ORA-01756"
        ]

        self._initUI()
        callbacks.addSuiteTab(self)
        callbacks.registerContextMenuFactory(self)

        # Load or generate AI payloads
        self._load_or_generate_payloads()

        self.stdout.println("="*50)
        self.stdout.println("AI Phi3 Mini Scanner Loaded!")
        self.stdout.println("Payloads cached: {}".format(
            sum(len(p) for p in self.ai_payloads.values())
        ))
        self.stdout.println("="*50)

    # ---------------- UI ---------------- #
    def _initUI(self):
        self._tab = swing.JPanel(BorderLayout())
        self.tabbedPane = swing.JTabbedPane()

        cols = ["Time", "URL", "Vulnerability", "Parameter", "Payload", "Evidence"]
        self.model = table.DefaultTableModel(cols, 0)
        self.table = swing.JTable(self.model)
        scroll = swing.JScrollPane(self.table)
        scroll.setBorder(border.TitledBorder("Vulnerabilities Found"))
        self.tabbedPane.addTab("Results", scroll)

        self.progressBar = swing.JProgressBar(0, 100)
        self.progressBar.setStringPainted(True)
        self.progressBar.setString("Ready")

        bottomPanel = swing.JPanel(BorderLayout())
        bottomPanel.add(self.progressBar, BorderLayout.CENTER)

        self._tab.add(self.tabbedPane, BorderLayout.CENTER)
        self._tab.add(bottomPanel, BorderLayout.SOUTH)

    def getTabCaption(self):
        return "AI Scanner"

    def getUiComponent(self):
        return self._tab

    # ---------------- Context Menu ---------------- #
    def createMenuItems(self, invocation):
        menu = []
        item = swing.JMenuItem("Scan with AI Phi3 Mini")
        item.addActionListener(lambda x: self._scanSelected(invocation))
        menu.append(item)
        return menu

    def _scanSelected(self, invocation):
        messages = invocation.getSelectedMessages()
        if not messages:
            return
        for msg in messages:
            Thread(target=self._scanMessage, args=(msg,)).start()

    # ---------------- Payload Handling ---------------- #
    def _load_or_generate_payloads(self):
        cache_file = "payload_cache.json"
        if os.path.exists(cache_file):
            try:
                with open(cache_file) as f:
                    self.ai_payloads = json.load(f)
                return
            except Exception as e:
                self.stderr.println("Failed to load cache: " + str(e))

        self.stdout.println("Generating AI payloads using Phi3 Mini...")
        for vulnType in ["SQL Injection", "XSS", "Command Injection"]:
            payloads = self._getAIPayloads(vulnType)
            if not payloads:
                payloads = self.DEFAULT_PAYLOADS[vulnType]
            self.ai_payloads[vulnType] = payloads

        try:
            with open(cache_file, "w") as f:
                json.dump(self.ai_payloads, f)
        except Exception as e:
            self.stderr.println("Failed to save payload cache: " + str(e))

        self.stdout.println("AI payloads cached and ready.")

    def _getAIPayloads(self, vuln_type):
        try:
            prompt = """
Generate 200 {} payloads for web security testing.
Rules:
- Only output payload strings, one per line
- No destructive queries (DROP, INSERT, DELETE)
- Max 40 tokens per payload
""".format(vuln_type)

            data = json.dumps({
                "model": "phi3:mini",
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.1, "num_predict": 40}
            })

            req = urllib2.Request(self.ollama_url, data, {'Content-Type': 'application/json'})
            response = urllib2.urlopen(req, timeout=180)  # increased timeout
            resp_json = json.loads(response.read())

            payloads = []
            if "response" in resp_json:
                for line in resp_json["response"].split("\n"):
                    line = line.strip()
                    line = re.sub(r"^\d+\.\s*", "", line)
                    if line:
                        payloads.append(line)

            return self._validatePayloads(payloads) + self.DEFAULT_PAYLOADS.get(vuln_type, [])

        except Exception as e:
            self.stderr.println("AI payload error: " + str(e))
            return self.DEFAULT_PAYLOADS.get(vuln_type, [])

    def _validatePayloads(self, payloads):
        clean = []
        for p in payloads:
            p = p.strip()
            if len(p) > 80:
                continue
            bad_keywords = ["select ", "drop table", "insert ", "update ", "delete "]
            if any(k in p.lower() for k in bad_keywords):
                continue
            clean.append(p)
        return list(set(clean))

    # ---------------- Request Sender ---------------- #
    def _sendPayload(self, messageInfo, paramName, payload):
        requestInfo = self._helpers.analyzeRequest(messageInfo)
        for param in requestInfo.getParameters():
            if param.getName() == paramName:
                newParam = self._helpers.buildParameter(paramName, payload, param.getType())
                newReq = self._helpers.updateParameter(messageInfo.getRequest(), newParam)
                resp = self._callbacks.makeHttpRequest(messageInfo.getHttpService(), newReq)
                if resp and resp.getResponse():
                    return self._helpers.bytesToString(resp.getResponse())
        return None

    # ---------------- Vulnerability Confirmations ---------------- #
    def _confirmSQLi(self, messageInfo, paramName):
        true_payload = "' OR 1=1--"
        false_payload = "' OR 1=2--"
        true_resp = self._sendPayload(messageInfo, paramName, true_payload)
        false_resp = self._sendPayload(messageInfo, paramName, false_payload)
        if true_resp and false_resp:
            if abs(len(true_resp) - len(false_resp)) > 20:
                return True
        return False

    def _confirmXSS(self, response, payload):
        if payload in response:
            if "&lt;" not in response and "&gt;" not in response:
                return True
        return False

    def _confirmCmd(self, response):
        indicators = ["uid=", "gid=", "root:x:", "nt authority", "volume serial number"]
        for i in indicators:
            if i.lower() in response.lower():
                return True
        return False

    # ---------------- Scanner ---------------- #
    def _scanMessage(self, messageInfo):
        url = str(messageInfo.getUrl())
        try:
            requestInfo = self._helpers.analyzeRequest(messageInfo)
            parameters = requestInfo.getParameters()
            if not parameters:
                return

            total_tests = len(parameters) * 3
            completed = 0

            for param in parameters:
                paramName = param.getName()
                for vulnType in ["SQL Injection", "XSS", "Command Injection"]:
                    payloads = self.ai_payloads.get(vulnType, [])
                    for payload in payloads:
                        completed += 1
                        pct = int(completed * 100.0 / total_tests)
                        self.progressBar.setValue(pct)
                        self.progressBar.setString("Testing {} on {}".format(vulnType, paramName))

                        newParam = self._helpers.buildParameter(paramName, payload, param.getType())
                        newRequest = self._helpers.updateParameter(messageInfo.getRequest(), newParam)
                        response = self._callbacks.makeHttpRequest(messageInfo.getHttpService(), newRequest)
                        if not response:
                            continue
                        respBytes = response.getResponse()
                        if respBytes is None:
                            continue
                        respStr = self._helpers.bytesToString(respBytes)

                        evidence = None

                        if vulnType == "SQL Injection" and self._confirmSQLi(messageInfo, paramName):
                            evidence = "True/False SQL response difference"
                        elif vulnType == "XSS" and self._confirmXSS(respStr, payload):
                            evidence = "Reflected XSS confirmed"
                        elif vulnType == "Command Injection" and self._confirmCmd(respStr):
                            evidence = "Command output detected"

                        if evidence:
                            ts = SimpleDateFormat("HH:mm:ss").format(Date())
                            key = (url, vulnType, paramName)
                            if key in self.reported:
                                break
                            self.reported.add(key)

                            self.model.addRow([ts, url, vulnType, paramName, payload, evidence])
                            self.stdout.println("[CONFIRMED] {} | {} | {}".format(vulnType, paramName, payload))
                            break

            self.progressBar.setValue(100)
            self.progressBar.setString("Scan Completed")
            time.sleep(1)
            self.progressBar.setValue(0)
            self.progressBar.setString("Ready")

        except Exception as e:
            self.stderr.println("Scan error: " + str(e))
            self.progressBar.setValue(0)
            self.progressBar.setString("Error")
