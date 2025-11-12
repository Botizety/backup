#!/usr/bin/env python3
"""
task_manager.py - Phase 4 Task Management

Implements:
1. Risk scoring for vulnerabilities
2. ExploitTask dataclass for task tracking with priority and attempt limits
3. Task initialization and state management
4. Priority-based task queue management
5. Attempt limit enforcement with retry logic
6. Asset grouping by host/service
7. Task manifest generation

Integrates with feasibility_filter.py and experiment.py for Phase 4.
"""

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple, Callable


class TaskState(Enum):
    """Exploit task execution states"""
    PLANNED = "PLANNED"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    ABORTED = "ABORTED"


# Risk scoring weights (centralized configuration)
ATTACK_SURFACE_WEIGHTS = {'Network': 1.0, 'Adjacent': 0.7, 'Local': 0.4, 'Physical': 0.2}
AUTOMATION_WEIGHTS = {True: 1.0, False: 0.3}


@dataclass
class ExploitTask:
    """
    Represents a single exploit task for automated testing.

    Fields:
        task_id: Unique UUID for task tracking
        finding_id: SHA-1 hash from parser.py (links to original finding)
        state: Current execution state
        attempts: Number of execution attempts
        script_path: Path to exploit script (if generated)
        target: Target specification (host:port)
        config: Configuration dict for exploit parameters
        risk_score: Calculated risk score (CVSS × surface_weight × automation_weight)
        priority: Task priority (defaults to risk_score)
        max_attempts: Maximum allowed attempts
        timestamps: Dict of state transition timestamps
        error_message: Last error message (if FAILED)
    """
    task_id: str
    finding_id: str
    state: TaskState
    attempts: int = 0
    script_path: Optional[str] = None
    target: str = ""
    config: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    priority: float = 0.0
    max_attempts: int = 3
    timestamps: Dict[str, str] = field(default_factory=dict)
    error_message: Optional[str] = None

    def __post_init__(self):
        """Initialize timestamps and priority on creation"""
        if not self.timestamps:
            self.timestamps = {"created": datetime.now().isoformat()}
        if self.priority == 0.0 and self.risk_score > 0.0:
            self.priority = self.risk_score

    def update_state(self, new_state: TaskState, error: Optional[str] = None) -> None:
        """Update task state and record timestamp"""
        self.state = new_state
        self.timestamps[new_state.value.lower()] = datetime.now().isoformat()
        if new_state == TaskState.FAILED and error:
            self.error_message = error

    def increment_attempts(self) -> None:
        """Increment attempt counter"""
        self.attempts += 1

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        data = asdict(self)
        data['state'] = self.state.value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ExploitTask':
        """Create ExploitTask from dictionary"""
        data_copy = data.copy()
        if 'state' in data_copy:
            data_copy['state'] = TaskState(data_copy['state'])
        return cls(**data_copy)


def compute_risk_score(finding: Dict[str, Any]) -> float:
    """
    Calculate risk score: r(f) = cvss × w_surface × w_auto

    Returns risk score (0.0-10.0)
    """
    cvss = finding.get('cvss') or 0.0
    attack_vector = finding.get('attack_vector', 'Local')
    automation_candidate = finding.get('automation_candidate', False)

    w_surface = ATTACK_SURFACE_WEIGHTS.get(attack_vector, 0.4)
    w_auto = AUTOMATION_WEIGHTS[automation_candidate]

    return round(cvss * w_surface * w_auto, 2)


def create_exploit_task(finding: Dict[str, Any], max_attempts: int = 3,
                       priority: Optional[float] = None) -> ExploitTask:
    """Create an ExploitTask from a feasible vulnerability finding"""
    return ExploitTask(
        task_id=str(uuid.uuid4()),
        finding_id=finding.get('finding_id', 'unknown'),
        state=TaskState.PLANNED,
        target=f"{finding.get('host_ip', 'unknown')}:{finding.get('port', 0)}",
        config={
            'host_ip': finding.get('host_ip', 'unknown'),
            'port': finding.get('port', 0),
            'service': finding.get('service', 'unknown'),
            'cvss': finding.get('cvss'),
            'cve': finding.get('cve'),
            'severity_bucket': finding.get('severity_bucket'),
            'attack_vector': finding.get('attack_vector'),
            'vuln_component': finding.get('vuln_component'),
            'title': finding.get('title')
        },
        risk_score=compute_risk_score(finding),
        priority=priority if priority is not None else compute_risk_score(finding),
        max_attempts=max_attempts
    )


def initialize_tasks(feasible_findings: List[Dict[str, Any]]) -> List[ExploitTask]:
    """Convert feasible findings to ExploitTasks sorted by priority (descending)"""
    tasks = [create_exploit_task(finding) for finding in feasible_findings]
    return sorted(tasks, key=lambda t: t.priority, reverse=True)


# Unified task filtering function
def filter_tasks(tasks: List[ExploitTask], predicate: Callable[[ExploitTask], bool]) -> List[ExploitTask]:
    """Generic task filtering with priority sorting"""
    return sorted([t for t in tasks if predicate(t)], key=lambda t: t.priority, reverse=True)


def sort_tasks_by_priority(tasks: List[ExploitTask]) -> List[ExploitTask]:
    """Sort tasks by priority (highest first)"""
    return sorted(tasks, key=lambda t: t.priority, reverse=True)


def should_retry_task(task: ExploitTask) -> bool:
    """Check if a task should be retried based on attempt limit"""
    return task.state == TaskState.FAILED and task.attempts < task.max_attempts


def get_retryable_tasks(tasks: List[ExploitTask]) -> List[ExploitTask]:
    """Filter tasks that can be retried and sort by priority"""
    return filter_tasks(tasks, should_retry_task)


def get_planned_tasks(tasks: List[ExploitTask]) -> List[ExploitTask]:
    """Filter tasks in PLANNED state and sort by priority"""
    return filter_tasks(tasks, lambda t: t.state == TaskState.PLANNED)


def get_next_task(tasks: List[ExploitTask]) -> Optional[ExploitTask]:
    """Get the next task to execute (PLANNED first, then retryable FAILED tasks)"""
    planned = get_planned_tasks(tasks)
    if planned:
        return planned[0]

    retryable = get_retryable_tasks(tasks)
    return retryable[0] if retryable else None


def group_tasks_by_attribute(tasks: List[ExploitTask],
                             key_func: Callable[[ExploitTask], Any]) -> Dict[Any, List[ExploitTask]]:
    """Generic task grouping function with priority sorting"""
    groups: Dict[Any, List[ExploitTask]] = {}
    for task in tasks:
        key = key_func(task)
        if key not in groups:
            groups[key] = []
        groups[key].append(task)

    # Sort within each group by priority
    for key in groups:
        groups[key].sort(key=lambda t: t.priority, reverse=True)

    return groups


def group_tasks_by_host(tasks: List[ExploitTask]) -> Dict[str, List[ExploitTask]]:
    """Group exploit tasks by host IP"""
    return group_tasks_by_attribute(tasks, lambda t: t.config.get('host_ip', 'unknown'))


def group_tasks_by_service(tasks: List[ExploitTask]) -> Dict[Tuple[str, str], List[ExploitTask]]:
    """Group exploit tasks by (host_ip, service) tuple"""
    return group_tasks_by_attribute(
        tasks,
        lambda t: (t.config.get('host_ip', 'unknown'), t.config.get('service', 'unknown'))
    )


def _compute_statistics(tasks: List[ExploitTask]) -> Dict[str, Any]:
    """Compute task statistics (unified helper)"""
    if not tasks:
        return {
            'total': 0,
            'state_counts': {},
            'avg_risk': 0.0,
            'max_risk': 0.0,
            'min_risk': 0.0
        }

    risk_scores = [t.risk_score for t in tasks]
    state_counts = {}
    for task in tasks:
        state_counts[task.state.value] = state_counts.get(task.state.value, 0) + 1

    return {
        'total': len(tasks),
        'state_counts': state_counts,
        'avg_risk': round(sum(risk_scores) / len(risk_scores), 2),
        'max_risk': round(max(risk_scores), 2),
        'min_risk': round(min(risk_scores), 2)
    }


def generate_task_manifest(tasks: List[ExploitTask],
                          output_path: Path = Path("tasks_manifest.json")) -> None:
    """Generate JSON manifest of all exploit tasks"""
    host_groups = group_tasks_by_host(tasks)
    stats = _compute_statistics(tasks)

    manifest = {
        "metadata": {
            "generated_at": datetime.now().isoformat(),
            "total_tasks": stats['total'],
            "total_hosts": len(host_groups),
            "avg_risk_score": stats['avg_risk'],
            "max_risk_score": stats['max_risk'],
            "state_distribution": stats['state_counts']
        },
        "hosts": [
            {
                "host_ip": host_ip,
                "task_count": len(host_tasks),
                "total_risk_score": round(sum(t.risk_score for t in host_tasks), 2),
                "max_risk_score": round(max(t.risk_score for t in host_tasks), 2),
                "task_ids": [t.task_id for t in host_tasks]
            }
            for host_ip, host_tasks in sorted(
                host_groups.items(),
                key=lambda x: sum(t.risk_score for t in x[1]),
                reverse=True
            )
        ],
        "tasks": [task.to_dict() for task in tasks]
    }

    with open(output_path, 'w') as f:
        json.dump(manifest, f, indent=2)

    print(f"[*] Task manifest written to: {output_path}")


def load_task_manifest(manifest_path: Path) -> List[ExploitTask]:
    """Load ExploitTask objects from manifest JSON"""
    if not manifest_path.exists():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    with open(manifest_path, 'r') as f:
        manifest = json.load(f)

    return [ExploitTask.from_dict(task_dict) for task_dict in manifest['tasks']]


def print_task_summary(tasks: List[ExploitTask]) -> None:
    """Print human-readable summary of tasks"""
    print("\n" + "=" * 70)
    print("EXPLOIT TASK SUMMARY")
    print("=" * 70)
    print(f"Total Tasks:     {len(tasks)}")

    if not tasks:
        print("=" * 70 + "\n")
        return

    stats = _compute_statistics(tasks)

    # State distribution
    print("\nState Distribution:")
    for state, count in sorted(stats['state_counts'].items()):
        print(f"  {state:12s}: {count}")

    # Risk statistics
    print(f"\nRisk Scores:")
    print(f"  Average:  {stats['avg_risk']:.2f}")
    print(f"  Maximum:  {stats['max_risk']:.2f}")
    print(f"  Minimum:  {stats['min_risk']:.2f}")

    # Host distribution
    host_groups = group_tasks_by_host(tasks)
    print(f"\nHost Distribution:")
    print(f"  Total Hosts: {len(host_groups)}")
    print(f"  Avg Tasks/Host: {len(tasks) / len(host_groups):.1f}")

    # Top 5 highest risk tasks
    top_tasks = sorted(tasks, key=lambda t: t.risk_score, reverse=True)[:5]
    print(f"\nTop 5 Highest Risk Tasks:")
    for i, task in enumerate(top_tasks, 1):
        title = task.config.get('title', 'Unknown')[:50]
        print(f"  {i}. [{task.risk_score:5.2f}] {task.target:20s} - {title}")

    print("=" * 70 + "\n")


# ============================================================================
# Integration Test / Demo
# ============================================================================

def _run_tests():
    """Combined test suite"""
    print("[*] Testing risk score calculation\n")

    test_findings = [
        {'cvss': 9.8, 'attack_vector': 'Network', 'automation_candidate': True, 'title': 'Remote Code Execution'},
        {'cvss': 7.5, 'attack_vector': 'Adjacent', 'automation_candidate': True, 'title': 'Adjacent Network Vuln'},
        {'cvss': 8.4, 'attack_vector': 'Local', 'automation_candidate': False, 'title': 'Local Privilege Escalation'}
    ]

    for finding in test_findings:
        score = compute_risk_score(finding)
        print(f"Title: {finding['title']}")
        print(f"  CVSS: {finding['cvss']}, Vector: {finding['attack_vector']}, Auto: {finding['automation_candidate']}")
        print(f"  Risk Score: {score}\n")

    print("[*] Testing task creation and management\n")

    # Sample findings
    sample_findings = [
        {
            'finding_id': 'abc123', 'host_ip': '192.168.1.100', 'port': 80, 'service': 'http',
            'cvss': 9.8, 'cve': 'CVE-2021-44228', 'severity_bucket': 'Critical',
            'attack_vector': 'Network', 'vuln_component': 'Log4j 2.14.1',
            'automation_candidate': True, 'title': 'Log4Shell RCE'
        },
        {
            'finding_id': 'def456', 'host_ip': '192.168.1.100', 'port': 445, 'service': 'microsoft-ds',
            'cvss': 9.8, 'cve': 'MS17-010', 'severity_bucket': 'Critical',
            'attack_vector': 'Network', 'vuln_component': 'SMBv1',
            'automation_candidate': True, 'title': 'EternalBlue'
        },
        {
            'finding_id': 'ghi789', 'host_ip': '192.168.1.101', 'port': 22, 'service': 'ssh',
            'cvss': 5.3, 'severity_bucket': 'Medium', 'attack_vector': 'Network',
            'vuln_component': 'OpenSSH 7.4', 'automation_candidate': True,
            'title': 'SSH User Enumeration'
        }
    ]

    tasks = initialize_tasks(sample_findings)
    print(f"Created {len(tasks)} tasks")
    print_task_summary(tasks)

    # Test grouping
    host_groups = group_tasks_by_host(tasks)
    print(f"Grouped into {len(host_groups)} hosts:")
    for host_ip, host_tasks in host_groups.items():
        print(f"  {host_ip}: {len(host_tasks)} tasks")
    print()

    # Generate manifest
    manifest_path = Path("test_tasks_manifest.json")
    generate_task_manifest(tasks, manifest_path)
    print(f"Manifest written to: {manifest_path}\n")

    # Test state transitions
    print("[*] Testing state transitions")
    task = tasks[0]
    print(f"Initial state: {task.state.value}")
    task.update_state(TaskState.EXECUTING)
    print(f"After EXECUTING: {task.state.value}")
    task.update_state(TaskState.SUCCEEDED)
    print(f"After SUCCEEDED: {task.state.value}")
    print(f"Timestamps: {task.timestamps}")
    print()


if __name__ == "__main__":
    print("=" * 70)
    print("PHASE 4 TASK MANAGEMENT TEST SUITE")
    print("=" * 70)
    print()

    try:
        _run_tests()
        print("[+] All tests completed successfully!")
    except Exception as e:
        print(f"[ERROR] Test failed: {e}")
        import traceback
        traceback.print_exc()
