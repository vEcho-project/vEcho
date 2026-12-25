import os
import logging
import json
import yaml
import markdown
import shutil
import re
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash

from flask import (
    Flask, render_template, request, jsonify, redirect, 
    url_for, flash, session, send_file
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user, 
    login_required, current_user
)

from core.rag_engine import RAGEngine
from core.knowledge_base import KnowledgeBase
from core.file_ops import KnowledgeFileOps

logger = logging.getLogger(__name__)


class User(UserMixin):
    """Simple user class for authentication"""
    def __init__(self, username):
        self.id = username
        self.username = username


def create_app(config_path: str = "config.yaml"):
    """Create and configure Flask application"""
    import os
    template_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'templates'))
    static_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'static'))
    app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
    
    # Load configuration
    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)
    
    app.config['SECRET_KEY'] = config['auth']['secret_key']
    app.config['MAX_CONTENT_LENGTH'] = config['upload']['max_file_size']
    app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(seconds=config['auth']['session_timeout'])
    
    # Initialize services
    rag_engine = RAGEngine(config_path)
    knowledge_base = KnowledgeBase(config_path)
    
    # Add custom Jinja2 filters
    @app.template_filter('datetime')
    def datetime_filter(timestamp):
        """Convert timestamp to datetime string"""
        try:
            if isinstance(timestamp, (int, float)):
                return datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')
            return str(timestamp)
        except:
            return str(timestamp)
    
    # Initialize login manager
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'login'
    
    @login_manager.user_loader
    def load_user(user_id):
        if user_id == config['auth']['username']:
            return User(user_id)
        return None
    
    # Authentication routes
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        """Login page"""
        if request.method == 'POST':
            username = request.form.get('username')
            password = request.form.get('password')
            
            if username == config['auth']['username'] and \
               password == config['auth']['password']:
                user = User(username)
                login_user(user, remember=True)
                next_page = request.args.get('next')
                return redirect(next_page or url_for('dashboard'))
            
            flash('Invalid username or password', 'error')
        
        return render_template('login.html')
    
    @app.route('/logout')
    @login_required
    def logout():
        """Logout"""
        logout_user()
        return redirect(url_for('login'))
    
    # Main pages
    @app.route('/')
    @login_required
    def index():
        """Redirect to dashboard"""
        return redirect(url_for('dashboard'))
    
    @app.route('/dashboard')
    @login_required
    def dashboard():
        """Dashboard showing system status"""
        status = rag_engine.get_status()
        kb_stats = knowledge_base.get_stats()
        return render_template('dashboard.html', 
                             status=status, 
                             stats=kb_stats)
    
    @app.route('/knowledge')
    @login_required
    def knowledge_list():
        """List all knowledge bases"""
        projects = knowledge_base.get_all_projects()
        stats = knowledge_base.get_stats()
        return render_template('knowledge.html', 
                             projects=projects, 
                             stats=stats)
    
    @app.route('/knowledge/<kb_type>')
    @login_required
    def knowledge_files(kb_type):
        """List files in a specific knowledge base"""
        files = knowledge_base.get_files(kb_type)
        # Sort by modified time, newest first
        files.sort(key=lambda x: x['modified'], reverse=True)
        return render_template('files.html', 
                             kb_type=kb_type, 
                             files=files)
    
    @app.route('/file/<kb_type>/<path:file_path>')
    @login_required
    def file_preview(kb_type, file_path):
        """Preview a markdown file"""
        content = knowledge_base.read_file(kb_type, file_path)
        if content:
            # Convert markdown to HTML
            html_content = markdown.markdown(
                content,
                extensions=['extra', 'codehilite', 'toc']
            )
            return render_template('file_preview.html',
                                 kb_type=kb_type,
                                 file_path=file_path,
                                 content=content,
                                 html_content=html_content)
        flash('File not found', 'error')
        return redirect(url_for('knowledge_files', kb_type=kb_type))
    
    @app.route('/query')
    @login_required
    def query_page():
        """Query interface"""
        projects = knowledge_base.get_all_projects()
        return render_template('query.html', projects=projects)
    
    @app.route('/upload')
    @login_required
    def upload_page():
        """Upload interface"""
        projects = knowledge_base.get_all_projects()
        return render_template('upload.html', projects=projects)
    
    @app.route('/config')
    @login_required
    def config_page():
        """Configuration management"""
        with open(config_path, 'r') as f:
            config_content = f.read()
        return render_template('config.html', config=config_content)
    
    @app.route('/tmp-knowledge')
    @login_required
    def tmp_knowledge():
        """Temporary knowledge management page"""
        tmp_path = Path('kb_tmp')
        files = KnowledgeFileOps.list_files(tmp_path) if tmp_path.exists() else []
        
        # Group files by project
        projects = {}
        for file in files:
            proj = file['project']
            if proj not in projects:
                projects[proj] = []
            projects[proj].append(file)
        
        # Get statistics
        stats = {
            'total_files': len(files),
            'total_projects': len(projects),
            'today_count': sum(1 for f in files if f['date'].startswith(datetime.now().strftime('%Y-%m-%d')))
        }
        
        return render_template('tmp_knowledge.html', 
                             projects=projects, 
                             stats=stats)
    
    @app.route('/analysis-outputs')
    @login_required
    def analysis_outputs():
        """Analysis results management page"""
        outputs_config = config.get('analysis_outputs', {})
        if not outputs_config.get('enabled', True):
            flash('Analysis outputs are disabled in configuration', 'warning')
            return redirect(url_for('dashboard'))
        
        base_path = Path(outputs_config.get('base_path', './analysis_outputs'))
        results_path = base_path / outputs_config.get('results_path', 'results')
        
        # List all result files
        files = KnowledgeFileOps.list_files(results_path) if results_path.exists() else []
        
        # Group by project and date
        outputs = {}
        for file in files:
            project = file.get('project', 'default')
            if project not in outputs:
                outputs[project] = []
            outputs[project].append(file)
        
        # Statistics
        stats = {
            'total_files': len(files),
            'total_projects': len(outputs),
            'today_count': sum(1 for f in files if f['date'].startswith(datetime.now().strftime('%Y-%m-%d'))),
            'vuln_true': sum(1 for f in files if f.get('metadata', {}).get('vuln_status') == 'yes'),
            'vuln_false': sum(1 for f in files if f.get('metadata', {}).get('vuln_status') == 'no'),
            'vuln_unknown': sum(1 for f in files if f.get('metadata', {}).get('vuln_status') == 'unknown')
        }
        
        return render_template('analysis_outputs.html',
                             outputs=outputs,
                             stats=stats)
    
    # API routes
    @app.route('/api/query', methods=['POST'])
    @login_required
    def api_query():
        """RAG query API"""
        data = request.get_json()
        query = data.get('query')
        project = data.get('project')
        
        if not query:
            return jsonify({'error': 'Query is required'}), 400
        
        results = rag_engine.query(query, project)
        return jsonify(results)
    
    @app.route('/api/upload/<kb_type>', methods=['POST'])
    def api_upload(kb_type):
        """Upload files API for analysis results and web interface"""
        # Check if request is from authenticated web user or has API key
        if not current_user.is_authenticated:
            # For automated uploads, we could add API key authentication here
            # For now, allow all uploads for testing
            pass
        
        if 'file' not in request.files and 'content' not in request.form:
            return jsonify({'error': 'No file or content provided'}), 400
        
        # Create project if it doesn't exist
        if kb_type != 'common' and kb_type not in knowledge_base.get_all_projects():
            knowledge_base.create_project(kb_type)
        
        files_saved = []
        
        # Handle file uploads
        if 'file' in request.files:
            files = request.files.getlist('file')
            
            for file in files:
                if file and file.filename:
                    filename = secure_filename(file.filename)
                    
                    # Check file extension
                    if not any(filename.endswith(ext) for ext in config['upload']['allowed_extensions']):
                        continue
                    
                    # Save file
                    content = file.read().decode('utf-8')
                    if knowledge_base.save_file(kb_type, filename, content):
                        files_saved.append(filename)
        
        # Handle direct content upload
        elif 'content' in request.form:
            content = request.form['content']
            filename = request.form.get('filename', f'upload_{datetime.now().strftime("%Y%m%d_%H%M%S")}.md')
            filename = secure_filename(filename)
            
            if knowledge_base.save_file(kb_type, filename, content):
                files_saved.append(filename)
        
        # Trigger index update
        if files_saved:
            rag_engine.update_knowledge_base(kb_type)
            return jsonify({
                'success': True,
                'files_saved': files_saved,
                'message': f'Saved {len(files_saved)} files and updated index'
            })
        
        return jsonify({'error': 'No files were saved'}), 400
    
    @app.route('/api/status')
    @login_required
    def api_status():
        """System status API"""
        return jsonify(rag_engine.get_status())
    
    @app.route('/api/index/refresh', methods=['POST'])
    @login_required
    def api_refresh_index():
        """Refresh index for a knowledge base"""
        data = request.get_json()
        kb_type = data.get('kb_type', 'common')
        force = data.get('force', False)
        
        success = rag_engine.update_knowledge_base(kb_type, force_rebuild=force)
        
        return jsonify({
            'success': success,
            'kb_type': kb_type,
            'message': f'Index {"rebuilt" if force else "updated"} for {kb_type}'
        })
    
    @app.route('/api/config', methods=['POST'])
    @login_required
    def api_update_config():
        """Update configuration file"""
        data = request.get_json()
        new_config = data.get('config')
        
        if not new_config:
            return jsonify({'error': 'No configuration provided'}), 400
        
        try:
            # Validate YAML
            yaml.safe_load(new_config)
            
            # Backup current config
            backup_path = f"{config_path}.backup.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            with open(config_path, 'r') as f:
                backup_content = f.read()
            with open(backup_path, 'w') as f:
                f.write(backup_content)
            
            # Save new config
            with open(config_path, 'w') as f:
                f.write(new_config)
            
            return jsonify({
                'success': True,
                'message': 'Configuration updated successfully. Please restart the service for changes to take effect.',
                'backup': backup_path
            })
            
        except yaml.YAMLError as e:
            return jsonify({'error': f'Invalid YAML: {str(e)}'}), 400
        except Exception as e:
            return jsonify({'error': f'Failed to save configuration: {str(e)}'}), 500
    
    @app.route('/api/file/<kb_type>/<path:file_path>', methods=['DELETE'])
    @login_required
    def api_delete_file(kb_type, file_path):
        """Delete a file from knowledge base"""
        success = knowledge_base.delete_file(kb_type, file_path)
        
        if success:
            # Update index
            rag_engine.update_knowledge_base(kb_type)
            return jsonify({'success': True, 'message': 'File deleted and index updated'})
        
        return jsonify({'error': 'Failed to delete file'}), 400
    
    # Temporary knowledge management APIs
    @app.route('/api/tmp/approve/<path:filepath>', methods=['POST'])
    @login_required
    def api_approve_file(filepath):
        """Approve a file from kb_tmp to kb"""
        try:
            tmp_path = Path('kb_tmp') / filepath
            kb_path = Path('kb')
            
            if not tmp_path.exists():
                return jsonify({'error': 'File not found'}), 404
            
            # Move file to kb
            success = KnowledgeFileOps.approve_file(tmp_path, kb_path)
            
            if success:
                # Determine project for index update
                parts = filepath.split('/')
                project = parts[0] if parts else 'common'
                
                # Update index
                rag_engine.update_knowledge_base(project)
                
                return jsonify({
                    'success': True,
                    'message': f'File approved and indexed in {project}'
                })
            
            return jsonify({'error': 'Failed to approve file'}), 500
            
        except Exception as e:
            logger.error(f"Error approving file: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/tmp/approve-all', methods=['POST'])
    @login_required
    def api_approve_all():
        """Approve all files from kb_tmp to kb"""
        try:
            tmp_path = Path('kb_tmp')
            kb_path = Path('kb')
            
            if not tmp_path.exists():
                return jsonify({'message': 'No files to approve'}), 200
            
            # Get all projects before moving files
            projects = set()
            for filepath in tmp_path.rglob('*.md'):
                rel_path = filepath.relative_to(tmp_path)
                project = rel_path.parts[0] if rel_path.parts else 'common'
                projects.add(project)
            
            # Approve all files
            count = KnowledgeFileOps.approve_all(tmp_path, kb_path)
            
            if count > 0:
                # Update indices for all affected projects
                for project in projects:
                    rag_engine.update_knowledge_base(project)
                
                return jsonify({
                    'success': True,
                    'message': f'Approved {count} files and updated indices',
                    'count': count
                })
            
            return jsonify({'message': 'No files were approved'}), 200
            
        except Exception as e:
            logger.error(f"Error approving all files: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/tmp/delete/<path:filepath>', methods=['DELETE'])
    @login_required
    def api_delete_tmp_file(filepath):
        """Delete a file from kb_tmp"""
        try:
            tmp_path = Path('kb_tmp') / filepath
            
            if not tmp_path.exists():
                return jsonify({'error': 'File not found'}), 404
            
            success = KnowledgeFileOps.delete_file(tmp_path)
            
            if success:
                return jsonify({
                    'success': True,
                    'message': 'Temporary file deleted'
                })
            
            return jsonify({'error': 'Failed to delete file'}), 500
            
        except Exception as e:
            logger.error(f"Error deleting tmp file: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/kb/delete/<path:filepath>', methods=['DELETE'])
    @login_required
    def api_delete_kb_file(filepath):
        """Delete a file from kb and update index"""
        try:
            kb_path = Path('kb') / filepath
            
            if not kb_path.exists():
                return jsonify({'error': 'File not found'}), 404
            
            # Determine project for index update
            parts = filepath.split('/')
            project = parts[0] if parts else 'common'
            
            success = KnowledgeFileOps.delete_file(kb_path)
            
            if success:
                # Update index
                rag_engine.update_knowledge_base(project)
                
                return jsonify({
                    'success': True,
                    'message': f'File deleted and index updated for {project}'
                })
            
            return jsonify({'error': 'Failed to delete file'}), 500
            
        except Exception as e:
            logger.error(f"Error deleting kb file: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/tmp/preview/<path:filepath>')
    @login_required
    def api_preview_tmp_file(filepath):
        """Preview a file from kb_tmp"""
        try:
            tmp_path = Path('kb_tmp') / filepath
            
            if not tmp_path.exists():
                return jsonify({'error': 'File not found'}), 404
            
            data = KnowledgeFileOps.read_markdown(tmp_path)
            
            # Convert markdown to HTML
            html_content = markdown.markdown(
                data.get('content', ''),
                extensions=['extra', 'codehilite', 'toc']
            )
            
            return jsonify({
                'success': True,
                'metadata': {k: v for k, v in data.items() if k != 'content'},
                'content': data.get('content', ''),
                'html': html_content
            })
            
        except Exception as e:
            logger.error(f"Error previewing tmp file: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/knowledge', methods=['POST'])
    @login_required
    def api_create_knowledge():
        """Create a new knowledge base"""
        try:
            data = request.json
            name = data.get('name', '').strip().lower()
            description = data.get('description', '')
            kb_type = data.get('type', 'project')
            
            # Validate name
            if not name:
                return jsonify({'success': False, 'error': 'Name is required'}), 400
            
            if not re.match(r'^[a-z0-9_-]+$', name):
                return jsonify({
                    'success': False, 
                    'error': 'Invalid name format. Use only lowercase letters, numbers, underscore and hyphen.'
                }), 400
            
            if name == 'common':
                return jsonify({'success': False, 'error': 'Cannot create knowledge base named "common"'}), 400
            
            # Check if already exists
            kb_path = Path('kb') / name
            if kb_path.exists():
                return jsonify({'success': False, 'error': f'Knowledge base "{name}" already exists'}), 400
            
            kb_tmp_path = Path('kb_tmp') / name
            
            # Create directory structure
            try:
                # Create in kb
                (kb_path / 'experiences' / 'sanitizers').mkdir(parents=True, exist_ok=True)
                (kb_path / 'experiences' / 'predefined').mkdir(parents=True, exist_ok=True)
                (kb_path / 'general').mkdir(parents=True, exist_ok=True)
                
                # Create in kb_tmp
                (kb_tmp_path / 'experiences' / 'sanitizers').mkdir(parents=True, exist_ok=True)
                (kb_tmp_path / 'experiences' / 'predefined').mkdir(parents=True, exist_ok=True)
                (kb_tmp_path / 'general').mkdir(parents=True, exist_ok=True)
                
                # Create README.md with metadata
                readme_content = f"""---
name: {name}
type: {kb_type}
created: {datetime.now().isoformat()}
description: {description}
---

# {name.replace('_', ' ').title()} Knowledge Base

{description}

## Structure

- `/general/` - General knowledge and documentation
- `/experiences/sanitizers/` - Security sanitizers and input handlers
- `/experiences/predefined/` - Predefined patterns and templates

## Usage

This knowledge base is accessible via:
- MCP tools with project header: `project:{name}`
- Web interface for management and editing
"""
                (kb_path / 'README.md').write_text(readme_content)
                
                # Initialize index for the new knowledge base
                rag_engine.update_knowledge_base(name)
                
                logger.info(f"Created new knowledge base: {name}")
                return jsonify({
                    'success': True,
                    'name': name,
                    'message': f'Knowledge base "{name}" created successfully'
                })
                
            except Exception as create_error:
                # Cleanup on failure
                if kb_path.exists():
                    shutil.rmtree(kb_path, ignore_errors=True)
                if kb_tmp_path.exists():
                    shutil.rmtree(kb_tmp_path, ignore_errors=True)
                raise create_error
                
        except Exception as e:
            logger.error(f"Error creating knowledge base: {e}")
            return jsonify({'success': False, 'error': str(e)}), 500
    
    @app.route('/api/knowledge/<name>', methods=['DELETE'])
    @login_required
    def api_delete_knowledge(name):
        """Delete a knowledge base (except common)"""
        try:
            # Validate
            if name == 'common':
                return jsonify({'success': False, 'error': 'Cannot delete common knowledge base'}), 403
            
            kb_path = Path('kb') / name
            kb_tmp_path = Path('kb_tmp') / name
            
            if not kb_path.exists():
                return jsonify({'success': False, 'error': f'Knowledge base "{name}" not found'}), 404
            
            # Create backup in trash
            trash_base = Path('kb_trash')
            trash_base.mkdir(exist_ok=True)
            
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            trash_path = trash_base / f"{name}_{timestamp}"
            
            # Backup kb directory
            if kb_path.exists():
                shutil.move(str(kb_path), str(trash_path))
                logger.info(f"Backed up {name} to {trash_path}")
            
            # Remove kb_tmp directory
            if kb_tmp_path.exists():
                trash_tmp_path = trash_base / f"{name}_tmp_{timestamp}"
                shutil.move(str(kb_tmp_path), str(trash_tmp_path))
                logger.info(f"Backed up {name} tmp to {trash_tmp_path}")
            
            # Delete index
            try:
                # Remove from vector store
                index_manager = rag_engine.index_manager
                if hasattr(index_manager, 'delete_collection'):
                    index_manager.delete_collection(name)
                else:
                    # Fallback: clear the collection
                    collection_name = f"{config.get('rag', {}).get('collection_prefix', 'kb')}_{name}"
                    if hasattr(index_manager.vector_store, '_collection'):
                        index_manager.vector_store._collection.delete(
                            where={"source": {"$contains": name}}
                        )
            except Exception as index_error:
                logger.warning(f"Could not fully clean index for {name}: {index_error}")
            
            logger.info(f"Deleted knowledge base: {name}")
            return jsonify({
                'success': True,
                'message': f'Knowledge base "{name}" deleted and backed up',
                'backup_path': str(trash_path)
            })
            
        except Exception as e:
            logger.error(f"Error deleting knowledge base: {e}")
            return jsonify({'success': False, 'error': str(e)}), 500
    
    @app.route('/api/file/<kb_type>/<path:file_path>', methods=['PUT'])
    @login_required
    def api_update_file(kb_type, file_path):
        """Update file content"""
        try:
            content = request.json.get('content', '')
            
            # Determine the full path
            if '/' in file_path:
                full_path = Path('kb') / kb_type / file_path
            else:
                full_path = Path('kb') / kb_type / file_path
            
            if not full_path.exists():
                return jsonify({'success': False, 'error': 'File not found'}), 404
            
            # Backup current content
            backup_dir = Path('kb_backups') / kb_type / file_path.replace('/', '_')
            backup_dir.mkdir(parents=True, exist_ok=True)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_path = backup_dir / f"backup_{timestamp}.md"
            shutil.copy2(full_path, backup_path)
            
            # Write new content
            full_path.write_text(content)
            
            # Update index
            rag_engine.update_knowledge_base(kb_type)
            
            logger.info(f"Updated file: {kb_type}/{file_path}")
            return jsonify({
                'success': True,
                'message': 'File updated successfully',
                'backup': str(backup_path)
            })
            
        except Exception as e:
            logger.error(f"Error updating file: {e}")
            return jsonify({'success': False, 'error': str(e)}), 500
    
    @app.route('/file/<kb_type>/<path:file_path>/edit')
    @login_required
    def file_edit(kb_type, file_path):
        """Edit file interface"""
        content = knowledge_base.read_file(kb_type, file_path)
        if content:
            return render_template('file_edit.html',
                                 kb_type=kb_type,
                                 file_path=file_path,
                                 content=content)
        flash('File not found', 'error')
        return redirect(url_for('knowledge_files', kb_type=kb_type))
    
    @app.route('/knowledge/<kb_type>/new')
    @login_required
    def file_new(kb_type):
        """Create new file interface"""
        # Get file type from query parameter
        file_type = request.args.get('type', 'general')
        
        # Generate template based on type
        templates = {
            'general': """---
title: New Knowledge
type: general
date: {date}
tags: []
---

# New Knowledge

## Overview

Describe the knowledge here...

## Details

### Section 1

Content...

### Section 2

Content...

## References

- Reference 1
- Reference 2
""",
            'sanitizer': """---
title: New Sanitizer
type: sanitizer
date: {date}
tags: [security, sanitizer]
---

# New Sanitizer

## Purpose

Describe what this sanitizer does...

## Implementation

```python
def sanitize_input(input_data):
    # Sanitization logic here
    return sanitized_data
```

## Usage

```python
# Example usage
clean_data = sanitize_input(user_input)
```

## Test Cases

- Test case 1: ...
- Test case 2: ...
""",
            'predefined': """---
title: New Template
type: predefined
date: {date}
tags: [template]
---

# New Template

## Description

What this template is for...

## Template

```
[Template content here]
```

## Variables

- `{{var1}}`: Description
- `{{var2}}`: Description

## Examples

### Example 1

...

### Example 2

...
"""
        }
        
        template = templates.get(file_type, templates['general'])
        template = template.format(date=datetime.now().strftime('%Y-%m-%d'))
        
        return render_template('file_new.html',
                             kb_type=kb_type,
                             file_type=file_type,
                             template=template)
    
    @app.route('/api/file/<kb_type>', methods=['POST'])
    @login_required
    def api_create_file(kb_type):
        """Create a new file"""
        try:
            data = request.json
            filename = data.get('filename', '').strip()
            content = data.get('content', '')
            file_type = data.get('type', 'general')
            
            if not filename:
                return jsonify({'success': False, 'error': 'Filename is required'}), 400
            
            # Sanitize filename
            safe_filename = secure_filename(filename)
            if not safe_filename.endswith('.md'):
                safe_filename += '.md'
            
            # Determine directory based on type
            if file_type == 'general':
                subdir = 'general'
            elif file_type in ['sanitizer', 'predefined']:
                subdir = f'experiences/{file_type}s'
            else:
                subdir = ''
            
            # Generate unique filename with timestamp
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            final_filename = f"{file_type}_{safe_filename.replace('.md', '')}_{timestamp}.md"
            
            # Create full path
            if subdir:
                file_path = Path('kb') / kb_type / subdir / final_filename
            else:
                file_path = Path('kb') / kb_type / final_filename
            
            # Ensure directory exists
            file_path.parent.mkdir(parents=True, exist_ok=True)
            
            # Write file
            file_path.write_text(content)
            
            # Update index
            rag_engine.update_knowledge_base(kb_type)
            
            logger.info(f"Created new file: {file_path}")
            return jsonify({
                'success': True,
                'filepath': str(file_path.relative_to('kb')),
                'message': f'File created successfully'
            })
            
        except Exception as e:
            logger.error(f"Error creating file: {e}")
            return jsonify({'success': False, 'error': str(e)}), 500
    
    # Analysis output management APIs
    @app.route('/api/analysis-outputs/<path:filepath>')
    @login_required
    def api_get_analysis_output(filepath):
        """Get analysis output content for preview"""
        try:
            outputs_config = config.get('analysis_outputs', {})
            base_path = Path(outputs_config.get('base_path', './analysis_outputs'))
            results_path = outputs_config.get('results_path', 'results')
            # The filepath comes relative to results/, so we need to add results/ prefix
            file_path = base_path / results_path / filepath
            
            # Security: prevent directory traversal
            file_path = file_path.resolve()
            base_path = base_path.resolve()
            if not str(file_path).startswith(str(base_path)):
                return jsonify({'error': 'Invalid file path'}), 403
            
            if not file_path.exists():
                return jsonify({'error': 'File not found'}), 404
            
            # Read markdown file with metadata
            content_data = KnowledgeFileOps.read_markdown(file_path)
            
            # Convert markdown to HTML for preview
            import markdown
            md = markdown.Markdown(extensions=['extra', 'codehilite', 'nl2br'])
            html_content = md.convert(content_data.get('content', ''))
            
            return jsonify({
                'success': True,
                'metadata': {k: v for k, v in content_data.items() if k != 'content'},
                'content': content_data.get('content', ''),
                'html': html_content,
                'filename': file_path.name,
                'filepath': str(filepath)
            })
        except Exception as e:
            logger.error(f"Error reading analysis output: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/analysis-outputs/<path:filepath>', methods=['DELETE'])
    @login_required
    def api_delete_analysis_output(filepath):
        """Delete an analysis output file"""
        try:
            outputs_config = config.get('analysis_outputs', {})
            base_path = Path(outputs_config.get('base_path', './analysis_outputs'))
            results_path = outputs_config.get('results_path', 'results')
            # The filepath comes relative to results/, so we need to add results/ prefix
            file_path = base_path / results_path / filepath
            
            # Security: prevent directory traversal
            file_path = file_path.resolve()
            base_path = base_path.resolve()
            if not str(file_path).startswith(str(base_path)):
                return jsonify({'error': 'Invalid file path'}), 403
            
            if not file_path.exists():
                return jsonify({'error': 'File not found'}), 404
            
            # Delete the file
            success = KnowledgeFileOps.delete_file(file_path)
            
            if success:
                logger.info(f"Deleted analysis output: {filepath}")
                return jsonify({
                    'success': True,
                    'message': f'File {file_path.name} deleted successfully'
                })
            else:
                return jsonify({'error': 'Failed to delete file'}), 500
                
        except Exception as e:
            logger.error(f"Error deleting analysis output: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/analysis-outputs/batch-delete', methods=['POST'])
    @login_required
    def api_batch_delete_outputs():
        """Batch delete analysis output files"""
        try:
            data = request.get_json()
            filepaths = data.get('filepaths', [])
            
            if not filepaths:
                return jsonify({'error': 'No files specified'}), 400
            
            outputs_config = config.get('analysis_outputs', {})
            base_path = Path(outputs_config.get('base_path', './analysis_outputs'))
            results_path = outputs_config.get('results_path', 'results')
            base_path = base_path.resolve()
            
            deleted = []
            failed = []
            
            for filepath in filepaths:
                try:
                    # The filepath comes relative to results/, so we need to add results/ prefix
                    file_path = base_path / results_path / filepath
                    file_path = file_path.resolve()
                    
                    # Security check
                    if not str(file_path).startswith(str(base_path)):
                        failed.append({'path': filepath, 'reason': 'Invalid path'})
                        continue
                    
                    if not file_path.exists():
                        failed.append({'path': filepath, 'reason': 'File not found'})
                        continue
                    
                    if KnowledgeFileOps.delete_file(file_path):
                        deleted.append(filepath)
                    else:
                        failed.append({'path': filepath, 'reason': 'Delete failed'})
                        
                except Exception as e:
                    failed.append({'path': filepath, 'reason': str(e)})
            
            logger.info(f"Batch delete: {len(deleted)} succeeded, {len(failed)} failed")
            
            return jsonify({
                'success': True,
                'deleted': deleted,
                'failed': failed,
                'message': f'Deleted {len(deleted)} files, {len(failed)} failed'
            })
            
        except Exception as e:
            logger.error(f"Error in batch delete: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/analysis-outputs/export')
    @login_required
    def api_export_outputs():
        """Export analysis outputs as JSON"""
        try:
            outputs_config = config.get('analysis_outputs', {})
            base_path = Path(outputs_config.get('base_path', './analysis_outputs'))
            results_path = base_path / outputs_config.get('results_path', 'results')
            
            # Collect all files with metadata
            files = KnowledgeFileOps.list_files(results_path) if results_path.exists() else []
            
            # Group by project
            export_data = {
                'exported_at': datetime.now().isoformat(),
                'total_files': len(files),
                'projects': {}
            }
            
            for file in files:
                project = file.get('project', 'default')
                if project not in export_data['projects']:
                    export_data['projects'][project] = []
                export_data['projects'][project].append({
                    'fingerprint': file['metadata'].get('fingerprint', file['name']),
                    'vuln_status': file['metadata'].get('vuln_status', 'unknown'),
                    'date': file['date'],
                    'path': file['path']
                })
            
            return jsonify(export_data)
            
        except Exception as e:
            logger.error(f"Error exporting outputs: {e}")
            return jsonify({'error': str(e)}), 500
    
    return app


def run_web_service(config_path: str = "config.yaml"):
    """Run the web service"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)
    
    app = create_app(config_path)
    app.run(
        host=config['system']['host'],
        port=config['system']['web_port'],
        debug=config['system']['debug']
    )
