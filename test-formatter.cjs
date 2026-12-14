"use strict";
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const context = {};
vm.createContext(context);
vm.runInContext(fs.readFileSync(__dirname + "/formatter-engine.js", "utf8") + ";this.format = LogFormatter.format;", context);
const format = context.format;
const details = "DeviceName\nserver.example\nFirstSeen [UTC]\n2026-11-27T17:35:59.4094507Z\ndescription\nA multiline description\nwith more text.\nseverity\nMedium";
assert.equal(format(details).text, "DeviceName: server.example\nFirstSeen [UTC]: 2026-11-27T17:35:59.4094507Z\ndescription: A multiline description\n  with more text.\nseverity: Medium");
assert.equal(format("Name\nEmail\nanalyst@example.test").text, "Name:\nEmail: analyst@example.test");
const command = "powershell.exe -Command \"$x='a:b';Write-Output $x\"";
const timeline = format("11/23/2026\n5:41:39 PM\n\n[12348]\npowershell.exe\nCommand line\n" + command + "\nImage file creation time\nOct 15, 2026 3:30:23 PM\n5:41:40 PM\nEvent happened", {mode: "timeline"});
assert.ok(timeline.text.includes("Process: powershell.exe (PID: 12348)"));
assert.ok(timeline.text.includes("Command line: " + command));
assert.ok(timeline.text.includes("Image file creation time: Oct 15, 2026 3:30:23 PM"));
assert.equal((timeline.text.match(/Time: /g) || []).length, 2);
const records = "27. 11. 2026 15:32:06\nid-1\nAnalyst\n27. 11. 2026 15:30:29\nid-2\nOther";
assert.ok(format(records, {mode: "rows", columns: "Time\nID\nUser"}).text.includes("User: Other"));
assert.ok(format(records, {mode: "rows"}).text.includes("Value 2: id-2"));
assert.ok(format(records, {mode: "rows", columns: "Time\nID"}).warnings.some(w => w.includes("heading count")));
assert.equal(format("UnknownKey\nValue\nNextKey\nAnother", {mode: "fields"}).text, "UnknownKey: Value\nNextKey: Another");
const graphDetails = 'DetectionTime\nNov 29, 2026 5:44:58 PM\nAppId\n18ed3507-a475-4ccb-b669-d66bc9f2a36e\nAppName\nUnknown/Custom App\nThreatScore\n80\nAlertTitle\nGraph API alert\nAlertDescription\nA service principal performed enumeration.\nMore description text.\nAlertDetails\n{\n"Name": "Sample",\n"Value": "KeepThis"\n}';
const graphOutput = format(graphDetails).text;
assert.ok(graphOutput.includes('DetectionTime: Nov 29, 2026 5:44:58 PM'));
assert.ok(graphOutput.includes('AppId: 18ed3507-a475-4ccb-b669-d66bc9f2a36e'));
assert.ok(graphOutput.includes('AlertDescription: A service principal performed enumeration.\n  More description text.'));
assert.ok(graphOutput.includes('AlertDetails: {\n  "Name": "Sample",\n  "Value": "KeepThis"\n  }'));
assert.equal(format('AppName\nPowerShell\nThreatScore\n80').text, 'AppName: PowerShell\nThreatScore: 80');
assert.equal(format('A random sentence\nSome ordinary text').text, 'A random sentence\nSome ordinary text');
assert.equal(format('description\n[\nName\n]\nseverity\nMedium').text, 'description: [\n  Name\n  ]\nseverity: Medium');
assert.equal(format("Custom\n\nNext\nvalue", {mode: "alternating"}).text, "Custom: \nNext: value");
assert.ok(format('source_cmd_line\n["incomplete').warnings.some(w => w.includes("incomplete")));
assert.equal(format("\nName\nAB").text, "Name: AB");
assert.ok(format("\nName\nAnalyst", {removeIcons: false}).text.includes(""));
console.log("Formatter checks passed: multiline fields, empty fields, timeline dates/processes, command preservation, rows, missing headings, alternating blanks, incomplete JSON, and icons.");
const brokenJson = '{"ThreatScore":80,"graphApiEndpoints":[ntType%20eq%20\'Principal\'","broken-url"]}';
const tailFields = {IsPoisonedBaseline:'false',BaselineDrift:'1',IsCumulativeExtraction:'true',IsPersistentRecon:'false',CumulativeHighRiskRequests:'385',HighRiskDays:'10',TotalRequests:'18',ReconCategories:'3',HighRiskRequests:'18',LongTermAnomalyRatio:'999',IsNewIdentity:'false',CategoriesAccessed:'["AppRoleAssignments","OAuthConsents"]',graphApiEndpoints:'["https://example.test/a"]',IPs:'["2001:db8::1"]',UserAgents:'["Mozilla/5.0"]'};
const fullSample = 'DetectionTime\nNov 29, 2026 5:44:58 PM\nAppId\n18ed3507-a475-4ccb-b669-d66bc9f2a36e\nAppName\nUnknown/Custom App\nThreatScore\n80\nAlertTitle\nGraph alert\nAlertDescription\nA service principal performed enumeration.\n\nAlertDetails\n'+brokenJson+'\n'+Object.entries(tailFields).flat().join('\n');
const fullResult = format(fullSample);
for (const [key,value] of Object.entries(tailFields)) assert.ok(fullResult.text.includes(key+': '+value), 'Missing field '+key);
assert.ok(fullResult.text.includes('AlertDetails: '+brokenJson));
assert.ok(fullResult.warnings.some(w=>w.includes('Malformed')));
for (const range of fullResult.headingRanges) assert.ok(fullResult.text.slice(range.start,range.end).endsWith(':'));
assert.equal(fullResult.headingRanges.length, 22);
console.log('Extended Graph alert regression passed, including malformed JSON, every following field, IPv6, arrays and heading ranges.');

const stamp = "Feb 10, 2026 9:15:30.123 PM";
const inlineCommand = 'Process: [4321] "example.exe" --log "C:\\Test Folder\\a.log" T1559';
const sample = [
  " parent.exe created process worker.exe  lab\\analyst parent.exe > worker.exe",
  "worker.exe opened file  nt authority\\system",
  " " + inlineCommand + "  LAB\\analyst worker.exe > ::ffff:192.0.2.1:1433  LAB\\analyst",
  " parent.exe created process worker.exe  lab\\analyst parent.exe > worker.exe",
  " worker.exe started"
].map(value => stamp + " " + value).join(" ");
const flattened = format(sample);
assert.equal(flattened.mode,"timeline");
assert.equal(flattened.text.split("\n\n").length,5);
assert.ok(flattened.text.includes("Account: nt authority\\system"));
assert.ok(flattened.text.includes(inlineCommand));
assert.ok(flattened.text.includes("Chain: worker.exe > ::ffff:192.0.2.1:1433"));
assert.equal(flattened.text.split("Account: LAB\\analyst").length,3);
assert.ok(flattened.text.endsWith("Event: worker.exe started"));
assert.ok(!flattened.text.includes(""));
assert.ok(format(sample,{removeIcons:false}).text.includes(""));
console.log("Single-line timeline checks passed");

const device = format([
  "Category","Computers","Discovery sources","DiscoverySource","OS","Sample OS","(Build 123)",
  "SAM name","- Security operations","Full","IP addresses","Private: 192.0.2.11","Public: 203.0.113.8",
  "First seen","May 1, 2025 9:39:09 AM","Last seen","Jun 2, 2025 1:39:15 PM",
  "Resources","- Asset group","Sample","/","https://example.test/print 1/5",
  "Device AAD id","example-id","Valid user","Invalid","Explanation line","continued.",
  "Device role","Vendor","- Model","- DLP policy sync details","Last sync","May 1, 2025, 1:34 PM",
  "Behavior monitoring/BM","nabled","Cloud resource details","esource type"
].join("\n"));
assert.equal(device.mode,"device");
for (const pair of ["Discovery sources: DiscoverySource","OS: Sample OS\n  (Build 123)","SAM name:\nSecurity operations: Full",
  "IP addresses: Private: 192.0.2.11\n  Public: 203.0.113.8","First seen: May 1, 2025 9:39:09 AM",
  "Asset group: Sample\nUnassigned: /","Unassigned: https://example.test/print 1/5",
  "Device AAD id: example-id","Valid user: Invalid\n  Explanation line\n  continued.",
  "Device role:\nVendor:\nModel:","Behavior monitoring/BM: nabled"]) assert.ok(device.text.includes(pair),pair);
assert.ok(device.warnings.some(w=>w.includes("damaged")));
assert.equal(format("Category\\\n&#x20;Laptop\\\n&#x20;Device id\\\n&#x20;ABC\\\n&#x20;Health state\\\n&#x20;Active").text,"Category: Laptop\nDevice id: ABC\nHealth state: Active");
const tableData = "TimeGenerated [UTC]\tUserPrincipalName\tResultType\n2025-01-01\t\t0\n2025-02-01\tanalyst@example.test\t1";
assert.equal(format(tableData).mode,"table");
assert.ok(format(tableData).text.includes("UserPrincipalName: \nResultType: 0"));
assert.equal(format(tableData+"\npartial").text,tableData+"\npartial");
assert.equal(format("metadata.event_type\nUSER_LOGIN\nprincipal.hostname\nhost01").text,"metadata.event_type: USER_LOGIN\nprincipal.hostname: host01");
console.log("Device, clipboard artifact, table and Chronicle checks passed");

const ips = Array.from({length:101},(_,i)=>"192.0.2."+(i+1));
assert.equal(format(ips.join(",")).text,ips.join("\n"));
assert.equal(format("10.0.0.1, 10.0.0.1;10.0.0.2").text,"10.0.0.1\n10.0.0.1\n10.0.0.2");
assert.equal(format("192.0.2.1,999.0.0.1").mode,"fields");
assert.equal(format("a :: b :: a",{mode:"list",separator:" :: "}).text,"a\nb\na");
assert.equal(format("a|b||c",{mode:"list",separator:"|"}).text,"a\nb\n\nc");
const firewall = {TimeGenerated:"Feb 10, 2025 1:15:00 PM",Action:"alert",Classification:"Potential traffic",IDS_Sev:"2",msg_original:"TCP request. Action: alert. Signature: 123.",Protocol:"TCP",Resource:"lab-fw",SigName:"Request",Signature:"123",SourceIP:"192.0.2.4",SourcePort:"50000",Target:"192.0.2.5"};
const preview = Object.values(firewall).join("\n")+"\n8443\n";
const expandedText = Object.entries(firewall).flat().join("\n");
const report = format(preview+expandedText);
assert.equal(report.mode,"fields");
assert.equal(report.text,Object.entries(firewall).map(([k,v])=>k+": "+v).join("\n"));
assert.equal(report.extras.join(","),"8443");
assert.ok(format(preview+expandedText,{collapse:false}).extras.includes("50000"));
assert.ok(format(preview.replace("50000","51234")+expandedText).extras.includes("51234"));
assert.equal(format("Custom field\nA\nSite zone\nB",{headings:"Custom field\nSite zone"}).text,"Custom field: A\nSite zone: B");
console.log("List, repeated summary, firewall and custom heading tests passed");
const unrelated = stamp+"\nIndependent event\nTimeGenerated\n"+stamp+"\nAction\nStarted\nProtocol\nUDP";
assert.ok(format(unrelated).text.includes("Independent event"));
assert.equal(format("Key\n",{mode:"alternating"}).text,"Key: ");
assert.equal(format("Key\n\nOther\nitem",{mode:"alternating"}).text,"Key: \nOther: item");
const ambiguous = "TimeGenerated\tIPAddress\tIPAddress\nT1\t192.0.2.1\t192.0.2.2";
assert.equal(format(ambiguous).text,ambiguous);
console.log("Timestamp, positional values and duplicate heading checks passed");
