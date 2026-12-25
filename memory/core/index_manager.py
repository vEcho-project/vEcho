import os
import logging
from typing import List, Dict, Optional, Set
from pathlib import Path
import hashlib
import json
import yaml

from llama_index.core import (
    SimpleDirectoryReader,
    VectorStoreIndex,
    StorageContext,
    Settings
)
from llama_index.vector_stores.chroma import ChromaVectorStore
from llama_index.embeddings.openai import OpenAIEmbedding
from llama_index.llms.openai import OpenAI
from llama_index.core.node_parser import SentenceSplitter

import chromadb
from chromadb.config import Settings as ChromaSettings

logger = logging.getLogger(__name__)


class IndexManager:
    """Manages vector indices for knowledge bases"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize index manager with configuration"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.rag_config = self.config['rag']
        self.persist_dir = Path(self.rag_config['vector_store']['persist_directory'])
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize ChromaDB client
        self.chroma_client = chromadb.PersistentClient(
            path=str(self.persist_dir),
            settings=ChromaSettings(anonymized_telemetry=False)
        )
        
        # Configure embeddings
        self.embedding = OpenAIEmbedding(
            model=self.rag_config['embedding']['model'],
            api_base=self.rag_config['embedding']['api_base'],
            api_key=self.rag_config['embedding']['api_key']
        )
        
        # Configure LLM if enabled
        if self.rag_config['llm']['enabled']:
            self.llm = OpenAI(
                model=self.rag_config['llm']['model'],
                api_base=self.rag_config['llm']['api_base'],
                api_key=self.rag_config['llm']['api_key'],
                temperature=self.rag_config['llm']['temperature'],
                max_tokens=self.rag_config['llm']['max_tokens']
            )
            Settings.llm = self.llm
        
        Settings.embed_model = self.embedding
        
        # Initialize node parser
        self.node_parser = SentenceSplitter(
            chunk_size=self.rag_config['chunk_size'],
            chunk_overlap=self.rag_config['chunk_overlap']
        )
        
        # Cache for indices
        self.indices_cache: Dict[str, VectorStoreIndex] = {}
        
        # File hash tracking for incremental updates
        self.hash_file = self.persist_dir / "file_hashes.json"
        self.file_hashes = self._load_file_hashes()
        
        logger.info("Index manager initialized")
    
    def _load_file_hashes(self) -> Dict[str, Dict[str, str]]:
        """Load file hashes from persistent storage"""
        if self.hash_file.exists():
            with open(self.hash_file, 'r') as f:
                return json.load(f)
        return {}
    
    def _save_file_hashes(self):
        """Save file hashes to persistent storage"""
        with open(self.hash_file, 'w') as f:
            json.dump(self.file_hashes, f, indent=2)
    
    def _get_file_hash(self, file_path: Path) -> str:
        """Calculate hash of a file"""
        hasher = hashlib.md5()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                hasher.update(chunk)
        return hasher.hexdigest()
    
    def _get_collection_name(self, kb_type: str) -> str:
        """Get ChromaDB collection name for a knowledge base"""
        prefix = self.rag_config['vector_store']['collection_prefix']
        return f"{prefix}{kb_type}"
    
    def get_or_create_index(self, kb_type: str, kb_path: Path) -> Optional[VectorStoreIndex]:
        """Get existing index or create new one for a knowledge base"""
        collection_name = self._get_collection_name(kb_type)
        
        # Check cache first
        if kb_type in self.indices_cache:
            return self.indices_cache[kb_type]
        
        try:
            # Get or create ChromaDB collection
            collection = self.chroma_client.get_or_create_collection(
                name=collection_name
            )
            
            # Create vector store
            vector_store = ChromaVectorStore(
                chroma_collection=collection
            )
            
            # Create storage context
            storage_context = StorageContext.from_defaults(
                vector_store=vector_store
            )
            
            # Check if index exists
            if collection.count() > 0:
                # Load existing index
                index = VectorStoreIndex.from_vector_store(
                    vector_store=vector_store,
                    storage_context=storage_context
                )
                logger.info(f"Loaded existing index for {kb_type}")
            else:
                # Create new index
                if kb_path.exists() and any(kb_path.rglob("*.md")):
                    documents = SimpleDirectoryReader(
                        input_dir=str(kb_path),
                        recursive=True,
                        filename_as_id=True,
                        required_exts=[".md", ".markdown"]
                    ).load_data()
                    
                    index = VectorStoreIndex.from_documents(
                        documents,
                        storage_context=storage_context,
                        node_parser=self.node_parser,
                        show_progress=True
                    )
                    logger.info(f"Created new index for {kb_type} with {len(documents)} documents")
                else:
                    # Create empty index
                    index = VectorStoreIndex(
                        nodes=[],
                        storage_context=storage_context
                    )
                    logger.info(f"Created empty index for {kb_type}")
            
            self.indices_cache[kb_type] = index
            return index
            
        except Exception as e:
            logger.error(f"Failed to get/create index for {kb_type}: {e}")
            return None
    
    def update_index(self, kb_type: str, kb_path: Path, force_rebuild: bool = False) -> bool:
        """Update index for a knowledge base (incremental or full rebuild)"""
        try:
            collection_name = self._get_collection_name(kb_type)
            
            if force_rebuild:
                # Delete existing collection
                try:
                    self.chroma_client.delete_collection(collection_name)
                    logger.info(f"Deleted existing collection for {kb_type}")
                except:
                    pass
                
                # Clear cache
                if kb_type in self.indices_cache:
                    del self.indices_cache[kb_type]
                
                # Clear file hashes
                if kb_type in self.file_hashes:
                    del self.file_hashes[kb_type]
            
            # Get current files
            current_files: Set[str] = set()
            file_changes = False
            
            if kb_path.exists():
                for file_path in kb_path.rglob("*.md"):
                    file_str = str(file_path)
                    current_files.add(file_str)
                    
                    # Check if file is new or modified
                    file_hash = self._get_file_hash(file_path)
                    
                    if kb_type not in self.file_hashes:
                        self.file_hashes[kb_type] = {}
                    
                    if file_str not in self.file_hashes[kb_type] or \
                       self.file_hashes[kb_type][file_str] != file_hash:
                        file_changes = True
                        self.file_hashes[kb_type][file_str] = file_hash
            
            # Check for deleted files
            if kb_type in self.file_hashes:
                for file_str in list(self.file_hashes[kb_type].keys()):
                    if file_str not in current_files:
                        file_changes = True
                        del self.file_hashes[kb_type][file_str]
            
            if file_changes or force_rebuild:
                # Rebuild index
                logger.info(f"Rebuilding index for {kb_type}")
                
                # Delete from cache
                if kb_type in self.indices_cache:
                    del self.indices_cache[kb_type]
                
                # Recreate index
                index = self.get_or_create_index(kb_type, kb_path)
                
                if index and kb_path.exists() and any(kb_path.rglob("*.md")):
                    # Delete existing collection
                    try:
                        self.chroma_client.delete_collection(collection_name)
                    except:
                        pass
                    
                    # Create new collection and index
                    collection = self.chroma_client.create_collection(
                        name=collection_name
                    )
                    
                    vector_store = ChromaVectorStore(
                        chroma_collection=collection
                    )
                    
                    storage_context = StorageContext.from_defaults(
                        vector_store=vector_store
                    )
                    
                    documents = SimpleDirectoryReader(
                        input_dir=str(kb_path),
                        recursive=True,
                        filename_as_id=True,
                        required_exts=[".md", ".markdown"]
                    ).load_data()
                    
                    index = VectorStoreIndex.from_documents(
                        documents,
                        storage_context=storage_context,
                        node_parser=self.node_parser,
                        show_progress=True
                    )
                    
                    self.indices_cache[kb_type] = index
                    logger.info(f"Index rebuilt for {kb_type} with {len(documents)} documents")
                
                # Save updated hashes
                self._save_file_hashes()
                return True
            else:
                logger.info(f"No changes detected for {kb_type}, skipping update")
                return True
                
        except Exception as e:
            logger.error(f"Failed to update index for {kb_type}: {e}")
            return False
    
    def delete_index(self, kb_type: str) -> bool:
        """Delete index for a knowledge base"""
        try:
            collection_name = self._get_collection_name(kb_type)
            
            # Delete from ChromaDB
            try:
                self.chroma_client.delete_collection(collection_name)
                logger.info(f"Deleted collection for {kb_type}")
            except:
                pass
            
            # Clear cache
            if kb_type in self.indices_cache:
                del self.indices_cache[kb_type]
            
            # Clear file hashes
            if kb_type in self.file_hashes:
                del self.file_hashes[kb_type]
                self._save_file_hashes()
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to delete index for {kb_type}: {e}")
            return False
    
    def get_all_indices(self) -> List[str]:
        """Get list of all indexed knowledge bases"""
        collections = self.chroma_client.list_collections()
        prefix = self.rag_config['vector_store']['collection_prefix']
        
        kb_types = []
        for collection in collections:
            if collection.name.startswith(prefix):
                kb_type = collection.name[len(prefix):]
                kb_types.append(kb_type)
        
        return kb_types