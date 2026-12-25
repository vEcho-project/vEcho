import os
import logging
from typing import Dict, List, Optional
from pathlib import Path
import yaml

logger = logging.getLogger(__name__)


class KnowledgeBase:
    """Manages knowledge base directories and files"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize knowledge base with configuration"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.base_path = Path(self.config['knowledge_base']['base_path'])
        self.common_path = Path(self.config['knowledge_base']['common_path'])
        self.project_prefix = Path(self.config['knowledge_base']['project_prefix'])
        
        # Ensure directories exist
        self.common_path.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Knowledge base initialized with base path: {self.base_path}")
    
    def get_all_projects(self) -> List[str]:
        """Get list of all project names"""
        projects = []
        if self.base_path.exists():
            for item in self.base_path.iterdir():
                if item.is_dir() and item.name != 'common':
                    projects.append(item.name)
        return projects
    
    def get_project_path(self, project_name: str) -> Path:
        """Get path for a specific project"""
        return self.project_prefix / project_name
    
    def create_project(self, project_name: str) -> bool:
        """Create a new project knowledge base"""
        project_path = self.get_project_path(project_name)
        try:
            project_path.mkdir(parents=True, exist_ok=True)
            logger.info(f"Created project knowledge base: {project_name}")
            return True
        except Exception as e:
            logger.error(f"Failed to create project {project_name}: {e}")
            return False
    
    def get_files(self, kb_type: str = "common") -> List[Dict]:
        """Get all markdown files in a knowledge base"""
        if kb_type == "common":
            path = self.common_path
        else:
            path = self.get_project_path(kb_type)
            
        files = []
        if path.exists():
            for file_path in path.rglob("*.md"):
                rel_path = file_path.relative_to(path)
                files.append({
                    'name': file_path.name,
                    'path': str(rel_path),
                    'full_path': str(file_path),
                    'size': file_path.stat().st_size,
                    'modified': file_path.stat().st_mtime
                })
        
        return files
    
    def save_file(self, kb_type: str, filename: str, content: str) -> bool:
        """Save a markdown file to knowledge base"""
        if kb_type == "common":
            base_path = self.common_path
        else:
            base_path = self.get_project_path(kb_type)
            base_path.mkdir(parents=True, exist_ok=True)
        
        file_path = base_path / filename
        
        try:
            # Ensure parent directories exist
            file_path.parent.mkdir(parents=True, exist_ok=True)
            
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(content)
            
            logger.info(f"Saved file {filename} to {kb_type} knowledge base")
            return True
        except Exception as e:
            logger.error(f"Failed to save file {filename}: {e}")
            return False
    
    def read_file(self, kb_type: str, file_path: str) -> Optional[str]:
        """Read a markdown file from knowledge base"""
        if kb_type == "common":
            base_path = self.common_path
        else:
            base_path = self.get_project_path(kb_type)
        
        full_path = base_path / file_path
        
        try:
            with open(full_path, 'r', encoding='utf-8') as f:
                return f.read()
        except Exception as e:
            logger.error(f"Failed to read file {file_path}: {e}")
            return None
    
    def delete_file(self, kb_type: str, file_path: str) -> bool:
        """Delete a file from knowledge base"""
        if kb_type == "common":
            base_path = self.common_path
        else:
            base_path = self.get_project_path(kb_type)
        
        full_path = base_path / file_path
        
        try:
            if full_path.exists():
                full_path.unlink()
                logger.info(f"Deleted file {file_path} from {kb_type}")
                return True
            return False
        except Exception as e:
            logger.error(f"Failed to delete file {file_path}: {e}")
            return False
    
    def get_stats(self) -> Dict:
        """Get statistics about the knowledge base"""
        stats = {
            'total_projects': len(self.get_all_projects()),
            'common_files': len(self.get_files('common')),
            'total_files': 0,
            'total_size': 0,
            'projects': {}
        }
        
        # Common stats
        for file_info in self.get_files('common'):
            stats['total_files'] += 1
            stats['total_size'] += file_info['size']
        
        # Project stats
        for project in self.get_all_projects():
            project_files = self.get_files(project)
            stats['projects'][project] = {
                'files': len(project_files),
                'size': sum(f['size'] for f in project_files)
            }
            stats['total_files'] += len(project_files)
            stats['total_size'] += stats['projects'][project]['size']
        
        return stats