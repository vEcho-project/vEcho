#!/usr/bin/env python3
"""
Knowledge Base RAG System
Main entry point for running MCP and Web services
"""

import os
import sys
import argparse
import logging
import signal
import threading
import subprocess
from pathlib import Path
import yaml

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from services.mcp_service import run_mcp_service
from services.web_service import run_web_service
from core.rag_engine import RAGEngine


def setup_logging(level="INFO"):
    """Setup logging configuration"""
    logging.basicConfig(
        level=getattr(logging, level),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('kb_system.log')
        ]
    )


def initialize_system(config_path):
    """Initialize the knowledge base system"""
    logger = logging.getLogger(__name__)
    
    try:
        # Load configuration
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        
        # Create necessary directories
        kb_base = Path(config['knowledge_base']['base_path'])
        kb_base.mkdir(exist_ok=True)
        
        common_path = Path(config['knowledge_base']['common_path'])
        common_path.mkdir(parents=True, exist_ok=True)
        
        # Initialize RAG engine to create indices
        logger.info("Initializing RAG engine and indices...")
        rag_engine = RAGEngine(config_path)
        
        # Build initial indices for existing content
        logger.info("Building indices for existing knowledge bases...")
        rag_engine.update_knowledge_base('common')
        
        for project in os.listdir(kb_base):
            project_path = kb_base / project
            if project_path.is_dir() and project != 'common':
                logger.info(f"Building index for project: {project}")
                rag_engine.update_knowledge_base(project)
        
        logger.info("System initialization complete")
        return True
        
    except Exception as e:
        logger.error(f"Failed to initialize system: {e}")
        return False


def run_mcp_in_thread(config_path, host="0.0.0.0", port=5010):
    """Run MCP service in a separate thread (HTTP-only)"""
    logger = logging.getLogger(__name__)
    logger.info(f"Starting MCP service in thread (HTTP-only)...")
    try:
        run_mcp_service(config_path, host=host, port=port)
    except Exception as e:
        logger.error(f"MCP service error: {e}")


def run_web_in_thread(config_path):
    """Run Web service in a separate thread"""
    logger = logging.getLogger(__name__)
    logger.info("Starting Web service in thread...")
    try:
        run_web_service(config_path)
    except Exception as e:
        logger.error(f"Web service error: {e}")


def signal_handler(sig, frame):
    """Handle shutdown signals"""
    logger = logging.getLogger(__name__)
    logger.info("Shutting down services...")
    sys.exit(0)


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='Knowledge Base RAG System')
    parser.add_argument(
        '--service',
        choices=['all', 'mcp', 'web'],
        default='all',
        help='Service to run (default: all)'
    )
    parser.add_argument(
        '--config',
        default='config.yaml',
        help='Configuration file path (default: config.yaml)'
    )
    parser.add_argument(
        '--init-only',
        action='store_true',
        help='Only initialize the system and exit'
    )
    parser.add_argument(
        '--rebuild-indices',
        action='store_true',
        help='Rebuild all indices before starting'
    )
    parser.add_argument(
        '--log-level',
        choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'],
        default='INFO',
        help='Logging level (default: INFO)'
    )
    parser.add_argument(
        '--mcp-host',
        default='0.0.0.0',
        help='MCP service host (default: 0.0.0.0)'
    )
    parser.add_argument(
        '--mcp-port',
        type=int,
        default=5010,
        help='MCP service port (default: 5010)'
    )
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.log_level)
    logger = logging.getLogger(__name__)
    
    # Register signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    logger.info("=" * 60)
    logger.info("Knowledge Base RAG System Starting")
    logger.info("=" * 60)
    
    # Check if config exists
    if not Path(args.config).exists():
        logger.error(f"Configuration file not found: {args.config}")
        sys.exit(1)
    
    # Initialize system
    if not initialize_system(args.config):
        logger.error("System initialization failed")
        sys.exit(1)
    
    # Rebuild indices if requested
    if args.rebuild_indices:
        logger.info("Rebuilding all indices...")
        rag_engine = RAGEngine(args.config)
        results = rag_engine.rebuild_all_indices()
        for kb_type, success in results.items():
            status = "✓" if success else "✗"
            logger.info(f"  {status} {kb_type}")
    
    # Exit if init-only
    if args.init_only:
        logger.info("Initialization complete (--init-only mode)")
        sys.exit(0)
    
    # Load config for service ports
    with open(args.config, 'r') as f:
        config = yaml.safe_load(f)
    
    # Start services based on argument
    threads = []
    
    if args.service in ['all', 'mcp']:
        logger.info("Starting MCP service (HTTP-only)...")
        if args.service == 'mcp':
            # Run directly if only MCP
            run_mcp_service(args.config, host=args.mcp_host, port=args.mcp_port)
        else:
            # Run in thread if running all services
            mcp_thread = threading.Thread(
                target=run_mcp_in_thread,
                args=(args.config, args.mcp_host, args.mcp_port),
                daemon=True
            )
            mcp_thread.start()
            threads.append(mcp_thread)
            logger.info(f"MCP service started on HTTP://{args.mcp_host}:{args.mcp_port}/mcp")
    
    if args.service in ['all', 'web']:
        logger.info("Starting Web service...")
        logger.info(f"Web interface: http://{config['system']['host']}:{config['system']['web_port']}")
        logger.info(f"Default login: {config['auth']['username']} / (check config.yaml)")
        
        if args.service == 'web':
            # Run directly if only Web
            run_web_service(args.config)
        else:
            # Run in thread if running all services
            web_thread = threading.Thread(
                target=run_web_in_thread,
                args=(args.config,),
                daemon=True
            )
            web_thread.start()
            threads.append(web_thread)
    
    # Keep main thread alive if running services in threads
    if threads:
        logger.info("All services started. Press Ctrl+C to shutdown.")
        try:
            for thread in threads:
                thread.join()
        except KeyboardInterrupt:
            logger.info("Shutdown requested")
            sys.exit(0)


if __name__ == '__main__':
    main()