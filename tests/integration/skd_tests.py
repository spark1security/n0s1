import logging
import os
import sys

# Allow running from repo root without installing the package
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

import n0s1.scanner as scanner

AI_ANALYSIS = False
ANALYZE_AI_RESULTS = False
REPORT_DIR = os.path.dirname(os.path.abspath(__file__))


def report_path(platform):
    """Per-test report file, so scans don't overwrite each other"""
    return os.path.join(REPORT_DIR, f"skd_{platform}_report.json")


def analyze_report(platform):
    """Run `n0s1 analyze --report-file` on the platform's existing scan report"""
    print("\n" + "="*60)
    print(f"Testing {platform.upper()}_ANALYZE")
    print("="*60)

    report_file = report_path(platform)
    if not os.getenv("N0S1_TOKEN"):
        print("SKIPPED: N0S1_TOKEN environment variable not set")
        return None
    if not os.path.exists(report_file):
        print(f"SKIPPED: report file [{report_file}] not found, run the scan first")
        return None

    print(f"Analyzing report file: {report_file}")
    status = scanner.SecretScanner(report_file=report_file, debug=True).analyze()
    print(f"Analyze status: {status}")
    return status


def test_local_scan():
    """Test local filesystem scanning"""
    print("\n" + "="*60)
    print("Testing LOCAL_SCAN")
    print("="*60)

    scan_path = os.getenv("LOCAL_SCAN_PATH", "./")

    scanner_instance = scanner.SecretScanner(
        target="local_scan",
        report_file=report_path("local"),
        scan_path=scan_path,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_local_analyze():
    """Test AI analysis of the existing Local scan report"""
    return analyze_report("local")


def test_slack_scan():
    """Test Slack scanning"""
    print("\n" + "="*60)
    print("Testing SLACK_SCAN")
    print("="*60)

    api_key = os.getenv("SLACK_TOKEN")
    if not api_key:
        print("SKIPPED: SLACK_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="slack_scan",
        report_file=report_path("slack"),
        api_key=api_key,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_slack_analyze():
    """Test AI analysis of the existing Slack scan report"""
    return analyze_report("slack")


def test_asana_scan():
    """Test Asana scanning"""
    print("\n" + "="*60)
    print("Testing ASANA_SCAN")
    print("="*60)

    api_key = os.getenv("ASANA_TOKEN")
    if not api_key:
        print("SKIPPED: ASANA_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="asana_scan",
        report_file=report_path("asana"),
        api_key=api_key,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_asana_analyze():
    """Test AI analysis of the existing Asana scan report"""
    return analyze_report("asana")


def test_zendesk_scan():
    """Test Zendesk scanning"""
    print("\n" + "="*60)
    print("Testing ZENDESK_SCAN")
    print("="*60)

    api_key = os.getenv("ZENDESK_TOKEN")
    email = os.getenv("ZENDESK_EMAIL", "marcelo@spark1.us")
    server = os.getenv("ZENDESK_SERVER", "spark1help")

    if not all([api_key, email, server]):
        print("SKIPPED: ZENDESK_TOKEN, ZENDESK_EMAIL, or ZENDESK_SERVER environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="zendesk_scan",
        report_file=report_path("zendesk"),
        server=server,
        email=email,
        api_key=api_key,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_zendesk_analyze():
    """Test AI analysis of the existing Zendesk scan report"""
    return analyze_report("zendesk")


def test_github_scan():
    """Test GitHub scanning"""
    print("\n" + "="*60)
    print("Testing GITHUB_SCAN")
    print("="*60)

    api_key = os.getenv("GITHUB_TOKEN")
    owner = os.getenv("GITHUB_OWNER")
    repo = os.getenv("GITHUB_REPO", "n0s1")
    branch = os.getenv("GITHUB_BRANCH", "main,ciconfig")  # Optional

    if not api_key:
        print("SKIPPED: GITHUB_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="github_scan",
        report_file=report_path("github"),
        owner=owner,
        repo=repo,
        branch=branch,
        api_key=api_key,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_github_analyze():
    """Test AI analysis of the existing GitHub scan report"""
    return analyze_report("github")


def test_gitlab_scan():
    """Test GitLab scanning"""
    print("\n" + "="*60)
    print("Testing GITLAB_SCAN")
    print("="*60)

    api_key = os.getenv("GITLAB_TOKEN")
    server = os.getenv("GITLAB_SERVER", "https://gitlab.com")
    owner = os.getenv("GITLAB_OWNER", "spark1.us")  # Optional
    repo = os.getenv("GITLAB_REPO")    # Optional
    branch = os.getenv("GITLAB_BRANCH", "dolores-sit-quos-explicabo-ut")  # Optional
    scope = "search:qe-python"

    if not api_key:
        print("SKIPPED: GITLAB_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="gitlab_scan",
        report_file=report_path("gitlab"),
        server=server,
        owner=owner,
        repo=repo,
        branch=branch,
        api_key=api_key,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1",
        scope=scope
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_gitlab_analyze():
    """Test AI analysis of the existing GitLab scan report"""
    return analyze_report("gitlab")


def test_wrike_scan():
    """Test Wrike scanning"""
    print("\n" + "="*60)
    print("Testing WRIKE_SCAN")
    print("="*60)

    api_key = os.getenv("WRIKE_TOKEN")
    if not api_key:
        print("SKIPPED: WRIKE_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="wrike_scan",
        report_file=report_path("wrike"),
        api_key=api_key,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_wrike_analyze():
    """Test AI analysis of the existing Wrike scan report"""
    return analyze_report("wrike")


def test_linear_scan():
    """Test Linear scanning"""
    print("\n" + "="*60)
    print("Testing LINEAR_SCAN")
    print("="*60)

    api_key = os.getenv("LINEAR_TOKEN")
    if not api_key:
        print("SKIPPED: LINEAR_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="linear_scan",
        report_file=report_path("linear"),
        api_key=api_key,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        report_format="n0s1"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_linear_analyze():
    """Test AI analysis of the existing Linear scan report"""
    return analyze_report("linear")


def test_jira_scan():
    """Test Jira scanning"""
    print("\n" + "="*60)
    print("Testing JIRA_SCAN")
    print("="*60)

    api_key = os.getenv("JIRA_TOKEN")
    email = os.getenv("JIRA_EMAIL", "marcelo@spark1.us")
    server = os.getenv("JIRA_SERVER", "https://spark1us.atlassian.net")
    scope = os.getenv("JIRA_SCOPE", "jql:project=MAR OR project=\"Auto Service\"")

    if not api_key:
        print("SKIPPED: JIRA_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="jira_scan",
        report_file=report_path("jira"),
        server=server,
        email=email,
        api_key=api_key,
        scope=scope,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        # report_format="sarif"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_jira_analyze():
    """Test AI analysis of the existing Jira scan report"""
    return analyze_report("jira")


def test_confluence_scan():
    """Test Confluence scanning"""
    print("\n" + "="*60)
    print("Testing CONFLUENCE_SCAN")
    print("="*60)

    api_key = os.getenv("CONFLUENCE_TOKEN", os.getenv("JIRA_TOKEN"))
    email = os.getenv("CONFLUENCE_EMAIL", "marcelo@spark1.us")
    server = os.getenv("CONFLUENCE_SERVER", "https://spark1us.atlassian.net")
    scope = os.getenv("CONFLUENCE_SCOPE", "cql:space=SEC and type=page")

    if not api_key:
        print("SKIPPED: CONFLUENCE_TOKEN or JIRA_TOKEN environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        target="confluence_scan",
        report_file=report_path("confluence"),
        server=server,
        email=email,
        api_key=api_key,
        scope=scope,
        debug=True,
        ai_analysis=AI_ANALYSIS,
        # report_format="sarif"
    )
    result = scanner_instance.scan()
    print(f"Result: {result}")
    scanner_instance.save_report()
    return result


def test_confluence_analyze():
    """Test AI analysis of the existing Confluence scan report"""
    return analyze_report("confluence")


def test_analyze_with_uuid():
    """Test AI analysis using a previously uploaded report UUID"""
    print("\n" + "="*60)
    print("Testing ANALYZE (with report UUID)")
    print("="*60)

    n0s1_token = os.getenv("N0S1_TOKEN")
    report_uuid = os.getenv("N0S1_REPORT_UUID")

    if not n0s1_token:
        print("SKIPPED: N0S1_TOKEN environment variable not set")
        return None
    if not report_uuid:
        print("SKIPPED: N0S1_REPORT_UUID environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        report_uuid=report_uuid,
        debug=True,
    )
    scanner_instance.analyze()
    return {"status": "completed"}


def test_analyze_with_report_file():
    """Test AI analysis using a local report file"""
    print("\n" + "="*60)
    print("Testing ANALYZE (with report file)")
    print("="*60)

    n0s1_token = os.getenv("N0S1_TOKEN")
    report_file = os.getenv("N0S1_REPORT_FILE")

    if not n0s1_token:
        print("SKIPPED: N0S1_TOKEN environment variable not set")
        return None
    if not report_file:
        print("SKIPPED: N0S1_REPORT_FILE environment variable not set")
        return None

    scanner_instance = scanner.SecretScanner(
        report_file=report_file,
        debug=True,
    )
    scanner_instance.analyze()
    return {"status": "completed"}


PLATFORMS = [
    ("Local", "local", test_local_scan, test_local_analyze),
    ("Slack", "slack", test_slack_scan, test_slack_analyze),
    ("Asana", "asana", test_asana_scan, test_asana_analyze),
    ("Zendesk", "zendesk", test_zendesk_scan, test_zendesk_analyze),
    ("GitHub", "github", test_github_scan, test_github_analyze),
    ("GitLab", "gitlab", test_gitlab_scan, test_gitlab_analyze),
    ("Wrike", "wrike", test_wrike_scan, test_wrike_analyze),
    ("Linear", "linear", test_linear_scan, test_linear_analyze),
    ("Jira", "jira", test_jira_scan, test_jira_analyze),
    ("Confluence", "confluence", test_confluence_scan, test_confluence_analyze),
]


def run_all_tests():
    """Run all platform tests.

    ANALYZE_AI_RESULTS=True: analyze the existing per-platform report files (no scans).
    ANALYZE_AI_RESULTS=False: scan every platform (with --ai-analysis when AI_ANALYSIS=True).
    """
    print("\n" + "="*60)
    print("N0S1 SCANNER - COMPREHENSIVE PLATFORM TESTS")
    print(f"AI_ANALYSIS={AI_ANALYSIS} | ANALYZE_AI_RESULTS={ANALYZE_AI_RESULTS}")
    print("="*60)

    if ANALYZE_AI_RESULTS:
        tests = [(f"{label} Analyze", analyze_func) for label, _, _, analyze_func in PLATFORMS]
    else:
        tests = [(f"{label} Scan", scan_func) for label, _, scan_func, _ in PLATFORMS]
        tests += [
            ("Analyze (UUID)", test_analyze_with_uuid),
            ("Analyze (File)", test_analyze_with_report_file),
        ]

    results = {}
    for test_name, test_func in tests:
        try:
            result = test_func()
            if result is None:
                results[test_name] = "SKIPPED"
            elif result == "error":
                results[test_name] = "FAILED: analyze returned error"
            elif isinstance(result, str):
                results[test_name] = f"PASSED | Analyze status: [{result}]"
            elif isinstance(result, dict):
                results[test_name] = f"PASSED | Total findings: [{len(result.get('findings', []))}]"
            else:
                results[test_name] = "PASSED"
        except Exception as e:
            print(f"ERROR in {test_name}: {str(e)}")
            results[test_name] = f"FAILED: {str(e)}"

    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    for test_name, status in results.items():
        print(f"{test_name:20s}: {status}")
    print("="*60)

    return results


def run_single_test(platform):
    """Run a single platform test: <platform> scans, <platform>_analyze analyzes its report"""
    test_map = {}
    for _, key, scan_func, analyze_func in PLATFORMS:
        test_map[key] = scan_func
        test_map[f"{key}_analyze"] = analyze_func
    test_map["analyze_uuid"] = test_analyze_with_uuid
    test_map["analyze_file"] = test_analyze_with_report_file

    platform_lower = platform.lower()
    if platform_lower in test_map:
        return test_map[platform_lower]()
    else:
        print(f"Unknown platform: {platform}")
        print(f"Available platforms: {', '.join(test_map.keys())}")
        return None


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    if len(sys.argv) > 1:
        run_single_test(sys.argv[1])
    else:
        run_all_tests()
