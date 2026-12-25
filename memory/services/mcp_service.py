import logging
import re
from typing import Optional, Dict, Any, Literal
import yaml
from pathlib import Path
from datetime import datetime

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers


import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from core.rag_engine import RAGEngine
from core.file_ops import KnowledgeFileOps

logger = logging.getLogger(__name__)


class MCPService:
    """MCP service for knowledge base queries (HTTP-only)"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize MCP service with FastMCP"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        # Initialize FastMCP server
        self.mcp = FastMCP(self.config['mcp']['server_name'])
        
        # Initialize RAG engine
        self.rag_engine = RAGEngine(config_path)
        
        # Register the tools
        self._register_tools()
        
        logger.info("MCP service initialized (HTTP-only mode)")
    
    def _get_project_from_header(self) -> Optional[str]:
        """Get project from HTTP header, no fallback"""
        try:
            headers = get_http_headers()
            project = headers.get("project")
            
            if project:
                # Validate project name (only alphanumeric, underscore, hyphen)
                if re.match(r'^[a-z0-9_-]+$', project, re.IGNORECASE):
                    return project
                else:
                    logger.warning(f"Invalid project name in header: {project}")
                    return None
            return None
        except Exception as e:
            logger.debug(f"No HTTP headers available: {e}")
            return None
    
    def _register_tools(self):
        """Register MCP tools - Only 3 essential tools without project parameters"""

        @self.mcp.tool
        def query_knowledge(query: str) -> str:
            """
            Query the knowledge base for relevant information.
            
            Args:
                query: The search query
            
            Returns:
                Search results and AI-generated answer
            """
            try:
                # Get project from header
                project = self._get_project_from_header()
                
                # Run the RAG query
                results = self.rag_engine.query(query, project)
                
                # Format response
                response_parts = []
                
                # Add project indicator
                if project:
                    response_parts.append(f"📁 **Project**: {project}")
                else:
                    response_parts.append("📚 **Searching**: Common knowledge base only")
                
                response_parts.append("")
                
                if results['combined_answer']:
                    response_parts.append(f"**Answer:** {results['combined_answer']}")
                    response_parts.append("\n---\n")
                
                if results['common_results']:
                    response_parts.append("**Common Knowledge Base Results:**")
                    for i, result in enumerate(results['common_results'][:3], 1):
                        response_parts.append(f"\n{i}. Source: {result['source']}")
                        response_parts.append(f"   Score: {result['score']:.3f}")
                        response_parts.append(f"   Content: {result['text'][:200]}...")
                
                if results['project_results'] and project:
                    response_parts.append(f"\n\n**Project '{project}' Knowledge Base Results:**")
                    for i, result in enumerate(results['project_results'][:3], 1):
                        response_parts.append(f"\n{i}. Source: {result['source']}")
                        response_parts.append(f"   Score: {result['score']:.3f}")
                        response_parts.append(f"   Content: {result['text'][:200]}...")
                
                if not results['common_results'] and not results['project_results']:
                    response_parts.append("No relevant results found in the knowledge base.")
                
                return "\n".join(response_parts)
                
            except Exception as e:
                logger.error(f"Query failed: {e}")
                return f"Error querying knowledge base: {str(e)}"
        
        @self.mcp.tool
        def save_knowledge(
            content: str,
            title: str,
            type: Literal["general", "sanitizer", "predefined"] = "general"
        ) -> str:
            """
            Save reusable knowledge to the knowledge base.
            
            Args:
                content: Knowledge content in Markdown format
                title: Title of the knowledge
                type: Type of knowledge:
                    - general: General knowledge not restricted by the project
                    - sanitizer: Sanitizer encountered in vulnerability tracing;framework or language-level mechanisms that influence taint propagation
                    - predefined: Predefined behaviors that can misleading lead to false positives
            
            Returns:
                Status message
            """
            try:
                # Determine target project based on type
                if type == "general":
                    # General knowledge always goes to common
                    target_project = "common"
                    target_dir = "general"
                else:
                    # Experience types require project from header
                    project = self._get_project_from_header()
                    
                    if not project:
                        return (
                            f"❌ **Error**: Project required for type '{type}'\n\n"
                            f"Your MCP client must include a project header:\n"
                            f"```bash\n"
                            f"claude mcp add kb-rag --transport http <url> --header \"project:<name>\"\n"
                            f"```\n\n"
                            f"Example:\n"
                            f"```bash\n"
                            f"claude mcp add kb-rag --transport http http://server:5010/mcp --header \"project:web_app\"\n"
                            f"```"
                        )
                    
                    target_project = project
                    target_dir = f"experiences/{type}s"
                
                # Determine base directory (kb_tmp or kb)
                use_tmp = self.config.get('save_tools', {}).get('use_tmp', True)
                base_dir = 'kb_tmp' if use_tmp else 'kb'
                
                # Construct file path
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                safe_title = "".join(c if c.isalnum() or c in "-_" else "_" for c in title)
                filename = f"{type}_{safe_title}_{timestamp}.md"
                
                # Create full path
                kb_path = Path(base_dir) / target_project / target_dir
                filepath = kb_path / filename
                
                # Prepare system metadata only
                meta = {
                    'type': type,
                    'project': target_project,
                    'timestamp': datetime.now().isoformat()
                }
                
                if type in ["sanitizer", "predefined"]:
                    meta['experience_type'] = type
                
                # Save file
                success = KnowledgeFileOps.save_markdown(filepath, title, content, meta)
                
                if success:
                    # If saved directly to kb, trigger index update
                    if not use_tmp:
                        self.rag_engine.update_knowledge_base(target_project)
                        return f"✅ Knowledge saved and indexed:\n📁 {target_project}/{target_dir}\n📄 {filename}"
                    else:
                        return f"✅ Knowledge saved for review:\n📁 {target_project}/{target_dir}\n📄 {filename}"
                else:
                    return "❌ Failed to save knowledge"
                    
            except Exception as e:
                logger.error(f"Failed to save knowledge: {e}")
                return f"❌ Error saving knowledge: {str(e)}"
        
        @self.mcp.tool
        def save_result(
            fingerprint: str,
            vuln_status: Literal["yes", "no", "unknown"],
            analysis: str
        ) -> str:
            """
            Save analysis result.
            
            Args:
                fingerprint: Unique identifier for the vulnerability
                vuln_status: Vulnerability status (yes/no/unknown)
                analysis: Your complete analysis process must be rigorous and detailed. Fully document your analysis process and explain the reasons for any false positives. If there are actual vulnerabilities involving ineffective or bypassed purifiers, explain how to bypass them.
            
            Returns:
                Status message
            """
            try:
                # Get project from header (required)
                project = self._get_project_from_header()
                
                if not project:
                    return (
                        "❌ **Error**: Project required for save_result\n\n"
                        "Your MCP client must include a project header:\n"
                        "```bash\n"
                        "claude mcp add kb-rag --transport http <url> --header \"project:<name>\"\n"
                        "```\n\n"
                        "Example:\n"
                        "```bash\n"
                        "claude mcp add kb-rag --transport http http://server:5010/mcp --header \"project:web_app\"\n"
                        "```"
                    )
                
                # Get analysis outputs configuration
                outputs_config = self.config.get('analysis_outputs', {})
                if not outputs_config.get('enabled', True):
                    return "Analysis outputs are disabled in configuration"
                
                base_path = Path(outputs_config.get('base_path', './analysis_outputs'))
                results_path = base_path / outputs_config.get('results_path', 'results')
                
                # Organize by project and date
                if outputs_config.get('organize_by_date', True):
                    date_dir = datetime.now().strftime("%Y-%m-%d")
                    output_dir = results_path / project / date_dir
                else:
                    output_dir = results_path / project
                
                # Create filename
                safe_fingerprint = "".join(c if c.isalnum() or c in "-_" else "_" for c in fingerprint)
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"result_{safe_fingerprint}_{timestamp}.md"
                filepath = output_dir / filename
                
                # Prepare metadata
                metadata = {
                    'fingerprint': fingerprint,
                    'vuln_status': vuln_status,
                    'is_vulnerability': vuln_status == "yes",
                    'project': project,
                    'type': 'result',
                    'timestamp': datetime.now().isoformat()
                }
                
                # Add status header to content
                status_icons = {
                    "yes": "✅",
                    "no": "❌",
                    "unknown": "❓"
                }
                status_messages = {
                    "yes": "Vulnerability Confirmed",
                    "no": "Not a Vulnerability (False Positive)",
                    "unknown": "Unable to Determine Status"
                }
                
                full_content = f"# {status_icons[vuln_status]} {fingerprint}\n\n"
                full_content += f"**Status**: {status_messages[vuln_status]}\n\n"
                full_content += f"---\n\n{analysis}"
                
                # Save file (NOT to kb or kb_tmp)
                success = KnowledgeFileOps.save_markdown(
                    filepath,
                    f"{fingerprint}_analysis",
                    full_content,
                    metadata
                )
                
                if success:
                    logger.info(f"Analysis result saved to: {filepath}")
                    date_str = date_dir if outputs_config.get('organize_by_date', True) else ""
                    return f"✅ Result saved:\n📁 {project}/{date_str}\n📄 {filename}\n🔖 Status: {vuln_status}"
                else:
                    return "❌ Failed to save analysis result"
                    
            except Exception as e:
                logger.error(f"Failed to save result: {e}")
                return f"❌ Error saving result: {str(e)}"
        
        @self.mcp.tool
        def get_document(
            file_path: str,
            source: Literal["kb", "kb_tmp"] = "kb"
        ) -> str:
            """
            Get complete content of a document from the knowledge base.
            
            Args:
                file_path: Relative path to the document (e.g., "common/general/python_best_practices.md")
                source: Source directory ("kb" for approved knowledge, "kb_tmp" for pending review)
            
            Returns:
                Complete document content with metadata
            """
            try:
                # Validate and construct safe file path
                if not file_path or '..' in file_path or file_path.startswith('/'):
                    return "❌ **Error**: Invalid file path. Use relative paths like 'common/general/file.md'"
                
                # Construct full path based on source
                base_path = Path(source)
                full_path = base_path / file_path
                
                # Ensure the path exists and is within allowed directories
                if not full_path.exists():
                    return f"❌ **Error**: File not found: {source}/{file_path}"
                
                if not full_path.is_file():
                    return f"❌ **Error**: Path is not a file: {source}/{file_path}"
                
                # Check file extension
                if full_path.suffix.lower() not in ['.md', '.markdown']:
                    return f"❌ **Error**: Only Markdown files (.md, .markdown) are supported"
                
                # Read the complete file content
                with open(full_path, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # Get file metadata
                file_stats = full_path.stat()
                file_size = file_stats.st_size
                modified_time = datetime.fromtimestamp(file_stats.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                
                # Format response with metadata and full content
                response_parts = [
                    f"📄 **Document**: {source}/{file_path}",
                    f"📊 **Size**: {file_size:,} bytes",
                    f"🕐 **Modified**: {modified_time}",
                    f"📁 **Source**: {'Approved Knowledge' if source == 'kb' else 'Pending Review'}",
                    "",
                    "---",
                    "",
                    content
                ]
                
                return "\n".join(response_parts)
                
            except PermissionError:
                return f"❌ **Error**: Permission denied accessing: {source}/{file_path}"
            except UnicodeDecodeError:
                return f"❌ **Error**: Unable to decode file as UTF-8: {source}/{file_path}"
            except Exception as e:
                logger.error(f"Failed to get document {file_path}: {e}")
                return f"❌ **Error**: Failed to read document: {str(e)}"
    
    def run_http(self, host: str = "0.0.0.0", port: int = 5010):
        """Run the MCP service with HTTP transport only
        
        Args:
            host: Host to bind to
            port: Port to bind to
        """
        logger.info(f"Starting MCP service (HTTP-only) on {host}:{port}")
        self.mcp.run(transport="http", host=host, port=port)


def run_mcp_service(config_path: str = "config.yaml", host: str = "0.0.0.0", port: int = 5010):
    """Run the MCP service (HTTP-only)
    
    Args:
        config_path: Path to configuration file
        host: Host to bind to
        port: Port to bind to
    """
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    service = MCPService(config_path)
    service.run_http(host=host, port=port)


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='MCP Service for Knowledge Base (HTTP-only)')
    parser.add_argument('--config', default='config.yaml', help='Configuration file path')
    parser.add_argument('--host', default='0.0.0.0', help='Host to bind to (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, default=5010, help='Port to bind to (default: 5010)')
    
    args = parser.parse_args()
    run_mcp_service(args.config, args.host, args.port)
