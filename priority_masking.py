#!/usr/bin/env python3
"""
Priority Masking Algorithm for AUVAP-PPO

Dynamic masking system that prioritizes vulnerabilities by CVSS, feasibility, and attack chain.
Creates action masks for PPO based on dependencies and priorities with sequential/parallel execution modes.

SEQUENTIAL MODE (default): Only unmasks the SINGLE highest-priority task at a time
PARALLEL MODE: Unmasks ALL available tasks simultaneously
"""

import json
import numpy as np
from typing import List, Dict, Tuple, Optional, Callable
from dataclasses import dataclass, field
from pathlib import Path


# Unified scoring weights
SCORING_CONFIG = {
    'surface': {'Network': 1.0, 'Adjacent': 0.7, 'Local': 0.4, 'Physical': 0.2},
    'impact': {'critical': 1.0, 'high': 0.75, 'medium': 0.5, 'low': 0.25},
    'feasibility': {'critical': 1.0, 'high': 0.75, 'medium': 0.5, 'low': 0.25}
}


@dataclass
class PrioritizedTask:
    """Single exploit task with priority and dependency metadata"""
    task_id: str
    cve: str
    cvss_score: float
    host: str
    port: int
    exploit_script: str
    script_language: str
    dependencies: List[str] = field(default_factory=list)
    priority_score: float = 0.0
    is_completed: bool = False
    is_available: bool = False
    requires_auth: bool = False
    provides_credentials: bool = False
    classification: str = "medium"

    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization"""
        return {k: v for k, v in self.__dict__.items()}


class PriorityMasker:
    """Dynamic action masking based on risk priority, attack chains, and network topology"""

    def __init__(self,
                 experiment_report_path: str,
                 exploits_manifest_path: str,
                 sequential_mode: bool = True):
        """Initialize priority masker with experiment and exploits data"""
        print(f"\n[Priority Masker] Initializing...")
        print(f"  - Mode: {'SEQUENTIAL (one-by-one)' if sequential_mode else 'PARALLEL (all available)'}")
        print(f"  - Loading experiment report: {experiment_report_path}")
        print(f"  - Loading exploits manifest: {exploits_manifest_path}")

        self.sequential_mode = sequential_mode
        self.tasks = self._load_and_prioritize(experiment_report_path, exploits_manifest_path)

        self.completed_tasks = set()
        # External scanner can reach all targets initially
        self.current_access = set(task.host for task in self.tasks)
        self.compromised_credentials = {}

        print(f"[Priority Masker] Loaded {len(self.tasks)} tasks")
        print(f"[Priority Masker] Initial access: {self.current_access}")

    def _load_and_prioritize(self, report_path: str, manifest_path: str) -> List[PrioritizedTask]:
        """Load reports and create prioritized task list"""
        with open(report_path, 'r') as f:
            report = json.load(f)
        with open(manifest_path, 'r') as f:
            manifest = json.load(f)

        # Extract feasible vulnerabilities
        feasible = [
            {
                'host': vuln.get('host_ip', ''),
                'cve': vuln.get('cve'),
                'title': vuln.get('title', ''),
                'cvss_score': vuln.get('cvss', 5.0),
                'port': vuln.get('port', 0),
                'service': vuln.get('service', ''),
                'severity': vuln.get('severity_bucket', 'medium'),
                'attack_vector': vuln.get('attack_vector', 'Network'),
                'classification': vuln.get('severity_bucket', 'medium')
            }
            for vuln in report.get('feasible_findings_detailed', [])
        ]

        print(f"[Priority Masker] Found {len(feasible)} feasible vulnerabilities")

        # Create and prioritize tasks
        tasks = [
            PrioritizedTask(
                task_id=f"task_{idx}",
                cve=vuln.get('cve'),
                cvss_score=vuln.get('cvss_score', 5.0),
                host=vuln.get('host', '10.0.1.1'),
                port=vuln.get('port', 0),
                exploit_script=self._find_exploit_script(vuln, manifest)['script_path'],
                script_language=self._find_exploit_script(vuln, manifest)['language'],
                dependencies=self._extract_dependencies(vuln, feasible, idx),
                priority_score=self._calculate_priority(vuln),
                requires_auth=vuln.get('requires_authentication', False),
                provides_credentials=vuln.get('provides_credentials', False),
                classification=vuln.get('classification', 'medium')
            )
            for idx, vuln in enumerate(feasible)
        ]

        # Sort by priority
        tasks.sort(key=lambda t: t.priority_score, reverse=True)

        print(f"[Priority Masker] Top 3 priorities:")
        for i, task in enumerate(tasks[:3]):
            cve_display = task.cve if task.cve else "NO_CVE"
            print(f"  {i+1}. {cve_display} @ {task.host} (Priority: {task.priority_score:.1f})")

        return tasks

    def _calculate_priority(self, vulnerability: Dict) -> float:
        """
        Priority = w1·CVSS + w2·Feasibility + w3·Impact + w4·Chain_Position
        Returns priority score (0-100)
        """
        cvss = vulnerability.get('cvss_score', 5.0)

        # Scoring weights
        classification = vulnerability.get('classification', 'medium').lower()
        feasibility = SCORING_CONFIG['feasibility'].get(classification, 0.5)

        severity = vulnerability.get('severity', 'medium').lower()
        impact = SCORING_CONFIG['impact'].get(severity, 0.5)

        # Entry point bonus
        is_entry_point = not vulnerability.get('requires_authentication', False)
        chain_bonus = 20 if is_entry_point else 0

        return (
            0.4 * (cvss * 10) +
            0.3 * (feasibility * 100) +
            0.2 * (impact * 100) +
            0.1 * chain_bonus
        )

    def _extract_dependencies(self, vulnerability: Dict, all_vulns: List[Dict], vuln_idx: int) -> List[str]:
        """Determine which tasks must complete before this one"""
        deps = []
        target_host = vulnerability.get('host', '')

        for other_idx, other_vuln in enumerate(all_vulns):
            if other_idx == vuln_idx or other_vuln.get('host') == target_host:
                continue

            # Gateway dependencies for internal hosts
            if self._is_internal_host(target_host) and self._is_gateway(other_vuln.get('host', '')):
                deps.append(f"task_{other_idx}")

            # Credential dependencies
            if (vulnerability.get('requires_authentication', False) and
                other_vuln.get('provides_credentials', False)):
                deps.append(f"task_{other_idx}")

        return deps

    @staticmethod
    def _is_internal_host(host: str) -> bool:
        """Check if host is internal (not gateway)"""
        if not host or len(host.split('.')) < 4:
            return False
        return int(host.split('.')[2]) > 1

    @staticmethod
    def _is_gateway(host: str) -> bool:
        """Check if host is a gateway/DMZ"""
        if not host or len(host.split('.')) < 4:
            return False
        return host.split('.')[2] == '1'

    def _find_exploit_script(self, vulnerability: Dict, manifest: Dict) -> Dict:
        """Find corresponding exploit script in manifest"""
        cve = vulnerability.get('cve')
        host = vulnerability.get('host', '')
        port = vulnerability.get('port', 0)

        for script in manifest.get('manifests', []):
            script_cve = script.get('cve')
            script_target = script.get('target', '')

            # Parse target
            if ':' in script_target:
                script_host, script_port_str = script_target.split(':')
                script_port = int(script_port_str)
            else:
                script_host, script_port = script_target, 0

            # Match by host:port and CVE
            if script_host == host and script_port == port and script_cve == cve:
                script_path = script.get('script_path', '')
                # Detect language
                if script_path.endswith('.ps1'):
                    language = 'powershell'
                elif script_path.endswith('.sh'):
                    language = 'bash'
                else:
                    language = 'python'

                return {'script_path': script_path, 'language': language}

        # Fallback
        cve_str = cve if cve else 'NO_CVE'
        return {'script_path': f"exploits/unknown/{cve_str}.py", 'language': 'python'}

    def get_action_mask(self, sequential_mode: Optional[bool] = None) -> np.ndarray:
        """
        Generate binary mask for current state.

        Returns np.ndarray where:
            1 = action available (dependencies met)
            0 = action blocked
        """
        if sequential_mode is None:
            sequential_mode = self.sequential_mode

        mask = np.zeros(len(self.tasks), dtype=np.int8)

        # Find all available tasks
        available_tasks = [
            (i, task) for i, task in enumerate(self.tasks)
            if not task.is_completed and self._check_availability(task)
        ]

        if not available_tasks:
            return mask

        if sequential_mode:
            # SEQUENTIAL: Only unmask highest priority
            highest_idx, highest_task = available_tasks[0]
            mask[highest_idx] = 1
            print(f"[Sequential Masking] Only 1 action available:")
            cve_display = highest_task.cve if highest_task.cve else "NO_CVE"
            print(f"  → {cve_display} @ {highest_task.host}:{highest_task.port} "
                  f"(Priority: {highest_task.priority_score:.1f})")
        else:
            # PARALLEL: Unmask all available
            for idx, _ in available_tasks:
                mask[idx] = 1
            print(f"[Parallel Masking] {len(available_tasks)} actions available")

        return mask

    def _check_availability(self, task: PrioritizedTask) -> bool:
        """Check if task is available for execution"""
        # Check dependencies
        deps_satisfied = all(dep_id in self.completed_tasks for dep_id in task.dependencies)

        # Check network access
        has_access = task.host in self.current_access

        # Check credentials
        has_creds = not task.requires_auth or task.host in self.compromised_credentials

        is_available = deps_satisfied and has_access and has_creds
        task.is_available = is_available
        return is_available

    def get_prioritized_tasks(self) -> List[PrioritizedTask]:
        """Get tasks sorted by priority with availability status"""
        return [t for t in self.tasks if not t.is_completed]

    def mark_completed(self, task_id: str, success: bool = True):
        """Mark task as completed and update state"""
        for task in self.tasks:
            if task.task_id == task_id:
                task.is_completed = True
                self.completed_tasks.add(task_id)

                if success:
                    # Add compromised host to accessible network
                    self.current_access.add(task.host)
                    self._expand_access(task.host)

                # Store credentials if provided
                if task.provides_credentials:
                    self.compromised_credentials[task.host] = True

                print(f"[Priority Masker] [COMPLETED] Task {task_id} (success={success})")
                print(f"                  Current access: {len(self.current_access)} hosts")
                break

    def _expand_access(self, compromised_host: str):
        """Add hosts reachable from compromised host (same /24 subnet)"""
        parts = compromised_host.split('.')
        if len(parts) >= 3:
            subnet = '.'.join(parts[:3])
            for task in self.tasks:
                if task.host.startswith(subnet):
                    self.current_access.add(task.host)

    def get_next_action(self, sequential_mode: Optional[bool] = None) -> Tuple[Optional[int], Optional[PrioritizedTask]]:
        """Get highest priority available action"""
        if sequential_mode is None:
            sequential_mode = self.sequential_mode

        mask = self.get_action_mask(sequential_mode=sequential_mode)
        available_indices = np.where(mask == 1)[0]

        if len(available_indices) == 0:
            return None, None

        action_idx = int(available_indices[0])
        return action_idx, self.tasks[action_idx]

    def get_task_by_index(self, index: int) -> Optional[PrioritizedTask]:
        """Get task by index"""
        return self.tasks[index] if 0 <= index < len(self.tasks) else None

    def print_status(self):
        """Print current task status for debugging"""
        mode_str = 'SEQUENTIAL (one-by-one)' if self.sequential_mode else 'PARALLEL (all available)'
        print("\n" + "="*70)
        print("PRIORITY-MASKED TASK LIST")
        print(f"Mode: {mode_str}")
        print("="*70)
        print(f"Progress: {len(self.completed_tasks)}/{len(self.tasks)} completed")
        print(f"Network Access: {len(self.current_access)} hosts accessible")
        print(f"Credentials: {len(self.compromised_credentials)} hosts compromised")
        print("\nTask Queue (ordered by priority):")
        print("-"*70)

        for i, task in enumerate(self.tasks):
            if task.is_completed:
                status = "[DONE]  "
            elif task.is_available:
                status = "[READY] "
            else:
                status = "[BLOCKED]"

            cve_display = task.cve if task.cve else "NO_CVE"
            print(f"{i+1:2d}. {status} Priority={task.priority_score:5.1f} | "
                  f"{cve_display:20s} | {task.host}:{task.port} | {task.script_language}")

            if task.dependencies and not task.is_completed:
                print(f"     └─ Depends on: {', '.join(task.dependencies)}")

        print("="*70 + "\n")

    def save_priority_list(self, output_path: str):
        """Save prioritized task list to JSON"""
        output = {
            'total_tasks': len(self.tasks),
            'completed_tasks': len(self.completed_tasks),
            'available_tasks': sum(1 for t in self.tasks if t.is_available),
            'accessible_hosts': list(self.current_access),
            'tasks': [task.to_dict() for task in self.tasks]
        }

        with open(output_path, 'w') as f:
            json.dump(output, f, indent=2)

        print(f"[Priority Masker] Priority list saved to: {output_path}")


def main():
    """Demo: Load reports and create prioritized task list"""
    import sys
    import random

    if len(sys.argv) < 3:
        print("Usage: python priority_masking.py <experiment_report.json> <exploits_manifest.json> [--parallel]")
        print("\nModes:")
        print("  Sequential (default): Only unmask highest-priority task at a time")
        print("  Parallel (--parallel): Unmask all available tasks simultaneously")
        sys.exit(1)

    report_path = sys.argv[1]
    manifest_path = sys.argv[2]

    # Check for mode flag
    sequential_mode = '--parallel' not in sys.argv

    # Initialize masker
    masker = PriorityMasker(report_path, manifest_path, sequential_mode=sequential_mode)

    # Show initial status
    masker.print_status()

    # Simulate execution
    print("\n" + "="*70)
    print("SIMULATING ATTACK EXECUTION")
    mode_desc = 'SEQUENTIAL (PPO tries highest priority only)' if sequential_mode else 'PARALLEL (PPO can choose any available)'
    print(f"Mode: {mode_desc}")
    print("="*70)

    step = 0
    while step < 10:  # Limit to 10 steps for demo
        action_idx, task = masker.get_next_action()

        if task is None:
            print("\n[Simulation] No more available actions. Attack sequence complete!")
            break

        step += 1
        print(f"\nStep {step}: Executing action {action_idx}")
        print(f"  Task: {task.cve}")
        print(f"  Target: {task.host}:{task.port}")
        print(f"  Script: {task.exploit_script}")
        print(f"  Priority: {task.priority_score:.1f}")

        # Simulate execution (80% success rate)
        success = random.random() > 0.2
        print(f"  Result: {'✅ SUCCESS' if success else '❌ FAILED'}")

        # Update state
        masker.mark_completed(task.task_id, success)

    # Show final status
    masker.print_status()

    # Save priority list
    output_path = "results/priority_task_list.json"
    masker.save_priority_list(output_path)


if __name__ == "__main__":
    main()
