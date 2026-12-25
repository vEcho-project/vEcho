import os
import shutil
import yaml
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, List, Any
import hashlib


class KnowledgeFileOps:
    """Handle file operations for knowledge base and temporary storage"""
    
    @staticmethod
    def save_markdown(
        filepath: Path,
        title: str,
        content: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> bool:
        """Save content as Markdown file with YAML front matter"""
        filepath.parent.mkdir(parents=True, exist_ok=True)
        
        # Prepare metadata
        meta = {
            'title': title,
            'date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'timestamp': datetime.now().isoformat(),
            **(metadata or {})
        }
        
        # Generate markdown with YAML front matter
        markdown_content = "---\n"
        markdown_content += yaml.dump(meta, default_flow_style=False, allow_unicode=True)
        markdown_content += "---\n\n"
        markdown_content += content
        
        # Write file
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(markdown_content)
        
        return True
    
    @staticmethod
    def read_markdown(filepath: Path) -> Dict[str, Any]:
        """Read Markdown file with YAML front matter"""
        if not filepath.exists():
            return {}
        
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Parse YAML front matter
        if content.startswith('---\n'):
            parts = content.split('---\n', 2)
            if len(parts) >= 3:
                front_matter = yaml.safe_load(parts[1]) or {}
                front_matter['content'] = parts[2].strip()
                return front_matter
        
        return {'content': content}
    
    @staticmethod
    def move_file(src: Path, dst: Path) -> bool:
        """Move file from source to destination, preserving directory structure"""
        if not src.exists():
            return False
        
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        
        # Clean up empty directories
        try:
            parent = src.parent
            while parent.name not in ['kb_tmp', 'kb']:
                if not any(parent.iterdir()):
                    parent.rmdir()
                parent = parent.parent
        except:
            pass
        
        return True
    
    @staticmethod
    def delete_file(filepath: Path) -> bool:
        """Delete a file and clean up empty parent directories"""
        if not filepath.exists():
            return False
        
        filepath.unlink()
        
        # Clean up empty directories
        try:
            parent = filepath.parent
            # Stop at these directories to prevent deleting base structure
            while parent.name not in ['kb_tmp', 'kb', 'analysis_outputs', 'results']:
                if not any(parent.iterdir()):
                    parent.rmdir()
                parent = parent.parent
        except:
            pass
        
        return True
    
    @staticmethod
    def list_files(
        base_path: Path,
        pattern: str = "*.md",
        recursive: bool = True
    ) -> List[Dict[str, Any]]:
        """List all files in a directory with metadata"""
        if not base_path.exists():
            return []
        
        files = []
        glob_func = base_path.rglob if recursive else base_path.glob
        
        for filepath in glob_func(pattern):
            rel_path = filepath.relative_to(base_path)
            data = KnowledgeFileOps.read_markdown(filepath)
            
            files.append({
                'path': str(rel_path),
                'full_path': str(filepath),
                'name': filepath.name,
                'title': data.get('title', filepath.stem),
                'type': data.get('type', 'general'),
                'project': data.get('project', 'common'),
                'date': data.get('date', 'Unknown'),
                'size': filepath.stat().st_size,
                'metadata': {k: v for k, v in data.items() if k != 'content'}
            })
        
        # Sort by modification time (newest first)
        files.sort(key=lambda x: x['date'], reverse=True)
        return files
    
    @staticmethod
    def mirror_structure(src_path: Path, dst_path: Path) -> bool:
        """Mirror directory structure from source to destination"""
        if not src_path.exists():
            return False
        
        for dirpath in src_path.rglob('*'):
            if dirpath.is_dir():
                rel_path = dirpath.relative_to(src_path)
                dst_dir = dst_path / rel_path
                dst_dir.mkdir(parents=True, exist_ok=True)
        
        return True
    
    @staticmethod
    def approve_file(tmp_path: Path, kb_path: Path) -> bool:
        """Move file from tmp to kb (approve operation)"""
        # Calculate relative path from kb_tmp
        if 'kb_tmp' in tmp_path.parts:
            idx = tmp_path.parts.index('kb_tmp')
            rel_path = Path(*tmp_path.parts[idx+1:])
        else:
            rel_path = tmp_path.name
        
        # Construct destination path
        dst_path = kb_path / rel_path
        
        # Move file
        return KnowledgeFileOps.move_file(tmp_path, dst_path)
    
    @staticmethod
    def approve_all(tmp_base: Path, kb_base: Path) -> int:
        """Approve all files from tmp to kb"""
        count = 0
        for filepath in tmp_base.rglob('*.md'):
            if KnowledgeFileOps.approve_file(filepath, kb_base):
                count += 1
        return count
