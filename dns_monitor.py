"""
Real-time DNS Monitoring Engine

This module provides continuous DNS monitoring capabilities with
statistics tracking and data collection for visualization.
"""

import threading
import time
from collections import deque
from typing import Optional, Callable
from dns_resolver import DNSResolver


class DNSMonitor:
    """
    Monitors DNS queries in real-time with statistics and history tracking.
    """
    
    def __init__(self, domain: str, server: str, record_type: str = "A", interval: float = 5.0):
        """
        Initialize DNS monitor.
        
        Args:
            domain: Domain to monitor
            server: DNS server to query
            record_type: DNS record type (default: A)
            interval: Query interval in seconds (default: 5.0)
        """
        self.domain = domain
        self.server = server
        self.record_type = record_type
        self.interval = interval
        
        # Data storage (keep last 50 data points)
        self.history = deque(maxlen=50)
        
        # Statistics
        self.total_queries = 0
        self.successful_queries = 0
        self.failed_queries = 0
        self.total_response_time = 0.0
        self.min_response_time = float('inf')
        self.max_response_time = 0.0
        self.current_response_time = 0.0
        
        # Monitoring state
        self.is_running = False
        self.monitor_thread: Optional[threading.Thread] = None
        
        # Callbacks
        self.on_data_update: Optional[Callable] = None
        self.on_alert: Optional[Callable] = None
        
        # Alert thresholds
        self.slow_threshold_ms = 200.0
        self.timeout_threshold_ms = 3000.0
        
    def start(self) -> None:
        """Start monitoring in background thread."""
        if self.is_running:
            return
            
        self.is_running = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        
    def stop(self) -> None:
        """Stop monitoring."""
        self.is_running = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=2.0)
            
    def reset_statistics(self) -> None:
        """Reset all statistics and history."""
        self.history.clear()
        self.total_queries = 0
        self.successful_queries = 0
        self.failed_queries = 0
        self.total_response_time = 0.0
        self.min_response_time = float('inf')
        self.max_response_time = 0.0
        self.current_response_time = 0.0
        
    def _monitor_loop(self) -> None:
        """Main monitoring loop (runs in background thread)."""
        resolver = DNSResolver(server=self.server, timeout=3.0)
        
        while self.is_running:
            try:
                # Perform DNS query
                result = resolver.resolve(self.domain, self.record_type)
                elapsed_ms = result.get('elapsed_ms', 0.0)
                
                # Update statistics
                self.total_queries += 1
                self.current_response_time = elapsed_ms
                
                if result.get('error'):
                    # Query failed
                    self.failed_queries += 1
                    status = 'error'
                    
                    # Trigger alert
                    if self.on_alert:
                        self.on_alert(f"Query failed: {result.get('error')}")
                else:
                    # Query succeeded
                    self.successful_queries += 1
                    self.total_response_time += elapsed_ms
                    self.min_response_time = min(self.min_response_time, elapsed_ms)
                    self.max_response_time = max(self.max_response_time, elapsed_ms)
                    status = 'success'
                    
                    # Check for slow response
                    if elapsed_ms > self.slow_threshold_ms and self.on_alert:
                        self.on_alert(f"Slow response: {elapsed_ms:.1f}ms")
                
                # Store data point
                data_point = {
                    'timestamp': time.time(),
                    'response_time': elapsed_ms,
                    'status': status,
                    'query_number': self.total_queries
                }
                self.history.append(data_point)
                
                # Notify UI of update
                if self.on_data_update:
                    self.on_data_update()
                    
            except Exception as e:
                # Unexpected error
                self.failed_queries += 1
                self.total_queries += 1
                
                if self.on_alert:
                    self.on_alert(f"Monitor error: {str(e)}")
            
            # Wait for next interval
            time.sleep(self.interval)
            
    def get_statistics(self) -> dict:
        """
        Get current monitoring statistics.
        
        Returns:
            Dictionary with statistics
        """
        avg_response_time = 0.0
        if self.successful_queries > 0:
            avg_response_time = self.total_response_time / self.successful_queries
            
        uptime_percent = 0.0
        if self.total_queries > 0:
            uptime_percent = (self.successful_queries / self.total_queries) * 100
            
        return {
            'total_queries': self.total_queries,
            'successful': self.successful_queries,
            'failed': self.failed_queries,
            'uptime_percent': uptime_percent,
            'avg_response_time': avg_response_time,
            'min_response_time': self.min_response_time if self.min_response_time != float('inf') else 0.0,
            'max_response_time': self.max_response_time,
            'current_response_time': self.current_response_time
        }
        
    def get_history_data(self) -> list:
        """
        Get historical data points.
        
        Returns:
            List of data points
        """
        return list(self.history)
