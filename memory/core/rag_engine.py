import logging
from typing import List, Dict, Optional, Union
from pathlib import Path
import yaml

from llama_index.core import QueryBundle
from llama_index.core.retrievers import VectorIndexRetriever
from llama_index.core.query_engine import RetrieverQueryEngine
from llama_index.core.response_synthesizers import get_response_synthesizer

from .knowledge_base import KnowledgeBase
from .index_manager import IndexManager

logger = logging.getLogger(__name__)


class RAGEngine:
    """Main RAG engine for knowledge base queries"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize RAG engine"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.knowledge_base = KnowledgeBase(config_path)
        self.index_manager = IndexManager(config_path)
        
        self.rag_config = self.config['rag']
        self.top_k = self.rag_config['top_k']
        self.enable_llm = self.rag_config['enable_llm']
        
        # Cache kb base path for intelligent path extraction
        self.kb_base_path = Path(self.config['knowledge_base']['base_path']).resolve()
        
        logger.info("RAG engine initialized")
    
    def query(self, 
              query: str, 
              project: Optional[str] = None,
              top_k: Optional[int] = None) -> Dict:
        """
        Query the knowledge base
        
        Args:
            query: The search query
            project: Optional project name to include (in addition to common)
            top_k: Number of results to return (overrides config)
        
        Returns:
            Dict containing query results
        """
        if top_k is None:
            top_k = self.top_k
        
        results = {
            'query': query,
            'project': project,
            'common_results': [],
            'project_results': [],
            'combined_answer': None,
            'success': True,
            'error': None
        }
        
        try:
            # Always query common knowledge base
            common_path = self.knowledge_base.common_path
            common_index = self.index_manager.get_or_create_index('common', common_path)
            
            if common_index:
                common_results = self._query_index(common_index, query, top_k)
                results['common_results'] = common_results
            
            # Query project knowledge base if specified
            if project:
                project_path = self.knowledge_base.get_project_path(project)
                if project_path.exists():
                    project_index = self.index_manager.get_or_create_index(project, project_path)
                    if project_index:
                        project_results = self._query_index(project_index, query, top_k)
                        results['project_results'] = project_results
                else:
                    logger.warning(f"Project {project} does not exist")
            
            # Combine results and generate answer if LLM is enabled
            if self.enable_llm and self.rag_config['llm']['enabled']:
                results['combined_answer'] = self._synthesize_answer(
                    query, 
                    results['common_results'], 
                    results['project_results']
                )
            
        except Exception as e:
            logger.error(f"Query failed: {e}")
            results['success'] = False
            results['error'] = str(e)
        
        return results
    
    def _extract_relative_path(self, full_path: str) -> str:
        """Extract relative path from absolute path for get_document usage
        
        Args:
            full_path: Absolute file path from metadata
            
        Returns:
            Relative path suitable for get_document calls
            
        Examples:
            "/path/to/kb/project_web/flask_apis.md" → "project_web/flask_apis.md"
            "/path/to/kb/common/general/file.md" → "common/general/file.md"
        """
        try:
            full_path_obj = Path(full_path).resolve()
            
            # Calculate relative path from kb base
            relative_path = full_path_obj.relative_to(self.kb_base_path)
            
            return str(relative_path)
            
        except (ValueError, OSError) as e:
            # Fallback to filename if path extraction fails
            logger.warning(f"Failed to extract relative path from {full_path}: {e}")
            return Path(full_path).name
    
    def _query_index(self, index, query: str, top_k: int) -> List[Dict]:
        """Query a single index and return results"""
        try:
            retriever = VectorIndexRetriever(
                index=index,
                similarity_top_k=top_k
            )
            
            nodes = retriever.retrieve(query)
            
            results = []
            for node in nodes:
                # Extract intelligent relative path for get_document usage
                full_path = node.node.metadata.get('file_path', '')
                relative_path = self._extract_relative_path(full_path) if full_path else node.node.metadata.get('file_name', 'unknown')
                
                results.append({
                    'text': node.node.text,
                    'score': node.score,
                    'metadata': node.node.metadata,
                    'source': relative_path  # Now shows path usable with get_document
                })
            
            return results
            
        except Exception as e:
            logger.error(f"Failed to query index: {e}")
            return []
    
    def _synthesize_answer(self, 
                          query: str, 
                          common_results: List[Dict], 
                          project_results: List[Dict]) -> str:
        """Synthesize a combined answer using LLM"""
        try:
            # Combine all context
            context_parts = []
            
            if common_results:
                context_parts.append("From Common Knowledge Base:")
                for i, result in enumerate(common_results[:3], 1):
                    context_parts.append(f"{i}. {result['text'][:500]}...")
            
            if project_results:
                context_parts.append("\nFrom Project Knowledge Base:")
                for i, result in enumerate(project_results[:3], 1):
                    context_parts.append(f"{i}. {result['text'][:500]}...")
            
            if not context_parts:
                return "No relevant information found in the knowledge base."
            
            context = "\n".join(context_parts)
            
            # Generate answer using LLM
            from llama_index.llms.openai import OpenAI
            
            llm = OpenAI(
                model=self.rag_config['llm']['model'],
                api_base=self.rag_config['llm']['api_base'],
                api_key=self.rag_config['llm']['api_key'],
                temperature=self.rag_config['llm']['temperature']
            )
            
            prompt = f"""Based on the following context from our knowledge base, please answer the query.
            
Query: {query}

Context:
{context}

Please provide a comprehensive answer based on the above context. If the context doesn't contain enough information, say so."""

            response = llm.complete(prompt)
            return response.text
            
        except Exception as e:
            logger.error(f"Failed to synthesize answer: {e}")
            return f"Error generating answer: {str(e)}"
    
    def update_knowledge_base(self, kb_type: str, force_rebuild: bool = False) -> bool:
        """Update index for a specific knowledge base"""
        try:
            if kb_type == 'common':
                path = self.knowledge_base.common_path
            else:
                path = self.knowledge_base.get_project_path(kb_type)
                if not path.exists():
                    logger.error(f"Knowledge base {kb_type} does not exist")
                    return False
            
            return self.index_manager.update_index(kb_type, path, force_rebuild)
            
        except Exception as e:
            logger.error(f"Failed to update knowledge base {kb_type}: {e}")
            return False
    
    def rebuild_all_indices(self) -> Dict[str, bool]:
        """Rebuild all indices"""
        results = {}
        
        # Rebuild common
        results['common'] = self.update_knowledge_base('common', force_rebuild=True)
        
        # Rebuild all projects
        for project in self.knowledge_base.get_all_projects():
            results[project] = self.update_knowledge_base(project, force_rebuild=True)
        
        return results
    
    def get_status(self) -> Dict:
        """Get status of the RAG engine and indices"""
        status = {
            'engine': 'running',
            'llm_enabled': self.enable_llm and self.rag_config['llm']['enabled'],
            'indices': {},
            'knowledge_base_stats': self.knowledge_base.get_stats()
        }
        
        # Get index status
        for kb_type in self.index_manager.get_all_indices():
            collection_name = self.index_manager._get_collection_name(kb_type)
            collection = self.index_manager.chroma_client.get_collection(collection_name)
            status['indices'][kb_type] = {
                'documents': collection.count(),
                'indexed': True
            }
        
        return status