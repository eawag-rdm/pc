package html

import (
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"time"

	jsonformatter "github.com/eawag-rdm/pc/pkg/output/json"
	"github.com/eawag-rdm/pc/pkg/output/report"
)

// HTMLFormatter handles generation of static HTML reports
type HTMLFormatter struct{}

// NewHTMLFormatter creates a new HTML formatter instance
func NewHTMLFormatter() *HTMLFormatter {
	return &HTMLFormatter{}
}

// GenerateReport writes r as a static HTML file: the page embeds r's JSON
// document (the one -json prints) and its JavaScript renders it.
func (h *HTMLFormatter) GenerateReport(r *report.Report, outputPath string) error {
	data, err := jsonformatter.Render(r)
	if err != nil {
		return err
	}

	templateData := struct {
		JSONData    template.JS
		GeneratedAt string
		Title       string
	}{
		// encoding/json escapes <, > and & (and U+2028/U+2029), so no text
		// in the document can close the script element or break the literal.
		JSONData:    template.JS(data),
		GeneratedAt: time.Now().Format("2006-01-02 15:04:05"),
		Title:       "Package Checker Scanner Report",
	}

	// Create the HTML template
	tmpl := template.Must(template.New("report").Parse(htmlTemplate))

	// Ensure output directory exists
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	// Create the output file
	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create HTML file: %w", err)
	}
	defer file.Close()

	// Execute the template
	if err := tmpl.Execute(file, templateData); err != nil {
		return fmt.Errorf("failed to execute template: %w", err)
	}

	return nil
}

// HTML template with embedded CSS and JavaScript
const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{.Title}}</title>
    <style>
        :root {
            --primary-color: #035C77;
            --primary-light: #118EC6;
            --secondary-color: #64748b;
            --success-color: #10b981;
            --warning-color: #f59e0b;
            --error-color: #ef4444;
            --background-color: #ffffff;
            --surface-color: #f8fafc;
            --text-color: #1e293b;
            --text-secondary: #64748b;
            --border-color: #e2e8f0;
            --shadow: 0 1px 3px 0 rgba(0, 0, 0, 0.1);
            --sidebar-width: 280px;
            --eawag-primary: #035C77;
            --eawag-accent: #118EC6;
        }

        [data-theme="dark"] {
            --primary-color: #118EC6;
            --primary-light: #35A5D1;
            --background-color: #0f172a;
            --surface-color: #1e293b;
            --text-color: #f1f5f9;
            --text-secondary: #94a3b8;
            --border-color: #334155;
            --shadow: 0 1px 3px 0 rgba(0, 0, 0, 0.3);
            --eawag-primary: #118EC6;
            --eawag-accent: #35A5D1;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background-color: var(--background-color);
            color: var(--text-color);
            line-height: 1.4;
            font-size: 13px;
            transition: background-color 0.3s, color 0.3s;
        }

        .app-layout {
            display: flex;
            height: 100vh;
        }

        .sidebar {
            width: var(--sidebar-width);
            background: var(--surface-color);
            border-right: 1px solid var(--border-color);
            display: flex;
            flex-direction: column;
            box-shadow: var(--shadow);
        }

        .main-content {
            flex: 1;
            display: flex;
            flex-direction: column;
            overflow: hidden;
        }

        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 20px;
            background: var(--surface-color);
            border-bottom: 1px solid var(--border-color);
        }

        .header h1 {
            color: var(--primary-color);
            font-size: 1.5rem;
            font-weight: 600;
        }

        .header-controls {
            display: flex;
            gap: 12px;
            align-items: center;
        }

        .theme-toggle {
            background: var(--primary-color);
            color: white;
            border: none;
            padding: 6px 12px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 12px;
            transition: background-color 0.2s ease;
        }

        .theme-toggle:hover {
            background: var(--primary-light);
        }

        .filter-box {
            padding: 6px 10px;
            border: 1px solid var(--border-color);
            border-radius: 4px;
            background: var(--background-color);
            color: var(--text-color);
            width: 200px;
            font-size: 12px;
        }

        .stats-bar {
            display: flex;
            gap: 10px;
            padding: 8px 20px;
            background: var(--background-color);
            border-bottom: 1px solid var(--border-color);
            font-size: 11px;
        }

        .stat-item {
            display: flex;
            align-items: center;
            gap: 4px;
            padding: 4px 8px;
            background: var(--surface-color);
            border-radius: 4px;
        }

        .stat-number {
            font-weight: 600;
        }

        .scanned { color: var(--success-color); }
        .issues { color: var(--error-color); }
        .skipped { color: var(--warning-color); }
        .warnings { color: var(--warning-color); }
        .errors { color: var(--error-color); }

        .sidebar-header {
            padding: 15px;
            border-bottom: 1px solid var(--border-color);
            font-weight: 600;
            font-size: 14px;
        }

        .navigation {
            flex: 1;
            overflow-y: auto;
        }

        .nav-section {
            border-bottom: 1px solid var(--border-color);
        }

        .nav-section-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 15px;
            cursor: pointer;
            background: var(--background-color);
            transition: background-color 0.2s;
            font-size: 12px;
            font-weight: 600;
        }

        .nav-section-header:hover {
            background: var(--border-color);
        }

        .nav-section-header.active {
            background: var(--primary-color);
            color: white;
        }

        .nav-section-count {
            background: var(--border-color);
            color: var(--text-color);
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 10px;
        }

        .nav-section-header.active .nav-section-count {
            background: rgba(255, 255, 255, 0.2);
            color: white;
        }

        .nav-section-content {
            display: none;
            max-height: 300px;
            overflow-y: auto;
        }

        .nav-section-content:focus {
            outline: none;
        }

        .nav-section-content.expanded {
            display: block;
        }

        .nav-item {
            padding: 8px 15px 8px 25px;
            cursor: pointer;
            border-bottom: 1px solid var(--border-color);
            transition: background-color 0.2s;
            font-size: 11px;
        }

        .nav-item:hover {
            background: var(--border-color);
        }

        .nav-item.active {
            background: var(--primary-color);
            color: white;
        }

        .nav-item:last-child {
            border-bottom: none;
        }

        .nav-item-title {
            font-weight: 500;
            margin-bottom: 2px;
        }

        .nav-item-subtitle {
            color: var(--text-secondary);
            font-size: 10px;
        }

        .nav-item.active .nav-item-subtitle {
            color: rgba(255, 255, 255, 0.8);
        }

        .content-area {
            flex: 1;
            padding: 20px;
            overflow-y: auto;
            background: var(--background-color);
        }

        .content-header {
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 1px solid var(--border-color);
        }

        .content-title {
            font-size: 16px;
            font-weight: 600;
            color: var(--primary-color);
            margin-bottom: 4px;
        }

        .content-subtitle {
            font-size: 11px;
            color: var(--text-secondary);
        }

        .detail-item {
            margin-bottom: 15px;
            padding: 12px;
            background: var(--surface-color);
            border-radius: 6px;
            border: 1px solid var(--border-color);
        }

        .detail-header {
            font-weight: 600;
            margin-bottom: 6px;
            color: var(--text-color);
            font-size: 12px;
        }

        .detail-path {
            font-size: 10px;
            color: var(--text-secondary);
            margin-bottom: 6px;
            font-family: monospace;
        }

        .detail-content {
            font-size: 11px;
            color: var(--text-secondary);
            line-height: 1.5;
        }

        .issue-item {
            margin: 6px 0;
            padding: 8px;
            background: var(--background-color);
            border-left: 3px solid var(--error-color);
            border-radius: 0 4px 4px 0;
            font-size: 11px;
        }

        .issue-type {
            font-weight: 600;
            color: var(--error-color);
            margin-bottom: 3px;
            font-size: 10px;
        }

        .issue-message {
            color: var(--text-secondary);
            line-height: 1.4;
        }

        .footer {
            text-align: center;
            padding: 10px;
            color: var(--text-secondary);
            border-top: 1px solid var(--border-color);
            font-size: 10px;
        }

        .hidden {
            display: none !important;
        }

        @media (max-width: 768px) {
            .app-layout {
                flex-direction: column;
            }
            
            .sidebar {
                width: 100%;
                height: auto;
                max-height: 40vh;
            }
            
            .filter-box {
                width: 150px;
            }
            
            .stats-bar {
                flex-wrap: wrap;
                gap: 6px;
            }
        }
    </style>
</head>
<body data-theme="light">
    <div class="app-layout">
        <div class="sidebar">
            <div class="sidebar-header">Navigation</div>
            <div class="navigation">
                <div class="nav-section">
                    <div class="nav-section-header" onclick="toggleNavSection('files')" id="files-header">
                        <span>Files</span>
                        <span class="nav-section-count" id="files-count">0</span>
                    </div>
                    <div class="nav-section-content" id="files-content">
                        <!-- Files navigation will be populated by JavaScript -->
                    </div>
                </div>
                
                <div class="nav-section">
                    <div class="nav-section-header" onclick="toggleNavSection('checks')" id="checks-header">
                        <span>Checks</span>
                        <span class="nav-section-count" id="checks-count">0</span>
                    </div>
                    <div class="nav-section-content" id="checks-content">
                        <!-- Checks navigation will be populated by JavaScript -->
                    </div>
                </div>
                
                <div class="nav-section">
                    <div class="nav-section-header" onclick="showAllDetails('metadata')" id="metadata-header">
                        <span>Metadata</span>
                        <span class="nav-section-count" id="metadata-count">0</span>
                    </div>
                </div>

                <div class="nav-section">
                    <div class="nav-section-header" onclick="showAllDetails('rules')" id="rules-header">
                        <span>Rules</span>
                        <span class="nav-section-count" id="rules-count">0</span>
                    </div>
                </div>

                <div class="nav-section">
                    <div class="nav-section-header" onclick="showAllDetails('pdfs')" id="pdfs-header">
                        <span>PDF Files</span>
                        <span class="nav-section-count" id="pdfs-count">0</span>
                    </div>
                </div>
                
                <div class="nav-section">
                    <div class="nav-section-header" onclick="showAllDetails('skipped')" id="skipped-header">
                        <span>Skipped Files</span>
                        <span class="nav-section-count" id="skipped-count">0</span>
                    </div>
                </div>
                
                <div class="nav-section">
                    <div class="nav-section-header" onclick="showAllDetails('warnings')" id="warnings-header">
                        <span>Warnings</span>
                        <span class="nav-section-count" id="warnings-count">0</span>
                    </div>
                </div>
                
                <div class="nav-section">
                    <div class="nav-section-header" onclick="showAllDetails('errors')" id="errors-header">
                        <span>Errors</span>
                        <span class="nav-section-count" id="errors-count">0</span>
                    </div>
                </div>
            </div>
        </div>

        <div class="main-content">
            <div class="header">
                <h1>{{.Title}}</h1>
                <div class="header-controls">
                    <input type="text" class="filter-box" placeholder="Filter..." id="filterBox">
                    <button class="theme-toggle" onclick="toggleTheme()">🌙 Dark</button>
                </div>
            </div>

            <div class="stats-bar" id="statsBar">
                <!-- Stats will be populated by JavaScript -->
            </div>

            <div class="content-area" id="contentArea">
                <div class="content-header">
                    <div class="content-title" id="contentTitle">Select an item from the navigation</div>
                    <div class="content-subtitle" id="contentSubtitle">Choose a category and item to view details</div>
                </div>
                <div id="contentDetails">
                    <!-- Details will be populated by JavaScript -->
                </div>
            </div>
        </div>
    </div>

    <div class="footer">
        <div class="timestamp">Generated on {{.GeneratedAt}}</div>
    </div>

    <script>
        // Scan data from Go template: the JSON document of pkg/output/json
        const scanData = {{.JSONData}};

        // Global state
        let currentSection = null;
        let currentItem = null;

        // Debug: Log the data to console
        console.log('Scan data loaded:', scanData);

        // Every list of the document, [] when absent
        function list(value) {
            return Array.isArray(value) ? value : [];
        }

        const files = list(scanData.files);
        const repository = scanData.repository || {};
        const summary = scanData.summary || {};

        // Each rule's message by rule name; rules without one are absent
        const ruleMessages = new Map();
        list(scanData.rules).forEach(rule => {
            if (rule.message) {
                ruleMessages.set(rule.rule, rule.message);
            }
        });

        // A file's label: its path, a member's "<archive> > <path>"
        function fileLabel(file) {
            return file.archive ? file.archive + ' > ' + file.path : file.path;
        }

        // A notice's label: the file it is about, '' for a run-wide one
        function noticeLabel(notice) {
            return notice.path ? fileLabel(notice) : (notice.name || '');
        }

        // Every finding of the files and the repository, with its label
        function allFindings() {
            const out = [];
            files.forEach(file => {
                list(file.findings).forEach(finding => out.push({ label: fileLabel(file), finding: finding }));
            });
            list(repository.findings).forEach(finding => out.push({ label: 'Repository', finding: finding }));
            return out;
        }

        // Every skip of the files and the repository, with its label
        function allSkips() {
            const out = [];
            files.forEach(file => {
                list(file.skipped).forEach(skip => out.push({ label: fileLabel(file), skip: skip }));
            });
            list(repository.skipped).forEach(skip => out.push({ label: 'Repository', skip: skip }));
            return out;
        }

        // Theme management
        function toggleTheme() {
            const body = document.body;
            const button = document.querySelector('.theme-toggle');
            const currentTheme = body.getAttribute('data-theme');
            const newTheme = currentTheme === 'light' ? 'dark' : 'light';

            body.setAttribute('data-theme', newTheme);
            button.textContent = newTheme === 'light' ? '🌙 Dark' : '☀️ Light';

            localStorage.setItem('theme', newTheme);
        }

        // Load saved theme
        document.addEventListener('DOMContentLoaded', function() {
            const savedTheme = localStorage.getItem('theme') || 'light';
            document.body.setAttribute('data-theme', savedTheme);
            const button = document.querySelector('.theme-toggle');
            button.textContent = savedTheme === 'light' ? '🌙 Dark' : '☀️ Light';
        });

        // Navigation section toggle
        function toggleNavSection(sectionName) {
            const header = document.getElementById(sectionName + '-header');
            const content = document.getElementById(sectionName + '-content');
            const isExpanded = content.classList.contains('expanded');

            // Close all sections first and clear all active states
            document.querySelectorAll('.nav-section-content').forEach(c => c.classList.remove('expanded'));
            document.querySelectorAll('.nav-section-header').forEach(h => h.classList.remove('active'));
            document.querySelectorAll('.nav-item').forEach(item => item.classList.remove('active'));

            if (!isExpanded) {
                // Open this section
                content.classList.add('expanded');
                header.classList.add('active');
                currentSection = sectionName;

                // If first time opening, select first item and set focus
                const firstItem = content.querySelector('.nav-item');
                if (firstItem) {
                    selectNavItem(sectionName, firstItem.dataset.id);
                    // Set focus to the content area to enable keyboard navigation
                    content.focus();
                    content.setAttribute('tabindex', '0');
                } else {
                    // No items, but still set focus for potential future items
                    content.focus();
                    content.setAttribute('tabindex', '0');
                }
            } else {
                currentSection = null;
                showEmptyContent();
            }
        }

        // Select navigation item
        function selectNavItem(sectionName, itemId) {
            // Remove active from all nav items and section headers
            document.querySelectorAll('.nav-item').forEach(item => item.classList.remove('active'));
            document.querySelectorAll('.nav-section-header').forEach(h => h.classList.remove('active'));

            // Add active to selected item and its section header
            const selectedItem = Array.from(document.querySelectorAll('.nav-item')).find(item => item.dataset.section === sectionName && item.dataset.id === itemId);
            if (selectedItem) {
                selectedItem.classList.add('active');
                document.getElementById(sectionName + '-header').classList.add('active');
                currentItem = itemId;
                showItemDetails(sectionName, itemId);
            }
        }

        // Show item details in main content area. itemId is an index into
        // files or checks, or 'repository'; nothing is looked up by name.
        function showItemDetails(sectionName, itemId) {
            const contentTitle = document.getElementById('contentTitle');
            const contentSubtitle = document.getElementById('contentSubtitle');
            const contentDetails = document.getElementById('contentDetails');

            let html = '';
            let title = '';
            let subtitle = '';

            switch (sectionName) {
                case 'files':
                    if (itemId === 'repository') {
                        title = 'Repository';
                        subtitle = list(repository.findings).length + ' findings';
                        html = generateFindingsAndSkips(repository);
                        break;
                    }
                    const file = files[Number(itemId)];
                    if (file) {
                        title = file.name;
                        subtitle = fileLabel(file);
                        html = generateFileDetails(file);
                    }
                    break;

                case 'checks':
                    const check = list(scanData.checks)[Number(itemId)];
                    if (check) {
                        title = check.check;
                        subtitle = check.findings + ' findings';
                        html = generateCheckDetails(check);
                    }
                    break;
            }

            contentTitle.textContent = title;
            contentSubtitle.textContent = subtitle;
            contentDetails.innerHTML = html;
        }

        // Show empty content
        function showEmptyContent() {
            document.getElementById('contentTitle').textContent = 'Select an item from the navigation';
            document.getElementById('contentSubtitle').textContent = 'Choose a category and item to view details';
            document.getElementById('contentDetails').innerHTML = '';
        }

        // Filter functionality - now filters details instead of navigation
        function filterContent() {
            const filterTerm = document.getElementById('filterBox').value.toLowerCase();
            const detailItems = document.querySelectorAll('.detail-item');

            detailItems.forEach(item => {
                const text = item.textContent.toLowerCase();
                if (text.includes(filterTerm) || filterTerm === '') {
                    item.classList.remove('hidden');
                } else {
                    item.classList.add('hidden');
                }
            });
        }

        // Keyboard navigation
        document.addEventListener('keydown', function(event) {
            if (currentSection === 'files' || currentSection === 'checks') {
                const content = document.getElementById(currentSection + '-content');
                const items = content.querySelectorAll('.nav-item:not(.hidden)');
                const activeItem = content.querySelector('.nav-item.active');

                if (items.length === 0) return;

                let currentIndex = -1;
                if (activeItem) {
                    for (let i = 0; i < items.length; i++) {
                        if (items[i] === activeItem) {
                            currentIndex = i;
                            break;
                        }
                    }
                }

                let newIndex = currentIndex;

                if (event.key === 'ArrowDown') {
                    event.preventDefault();
                    newIndex = Math.min(currentIndex + 1, items.length - 1);
                } else if (event.key === 'ArrowUp') {
                    event.preventDefault();
                    newIndex = Math.max(currentIndex - 1, 0);
                }

                if (newIndex !== currentIndex && newIndex >= 0) {
                    const newItem = items[newIndex];
                    selectNavItem(currentSection, newItem.dataset.id);

                    // Scroll the selected item into view
                    newItem.scrollIntoView({
                        behavior: 'smooth',
                        block: 'nearest',
                        inline: 'nearest'
                    });
                }
            }
        });

        // Show all details for simple sections (metadata, rules, pdfs, skipped, warnings, errors)
        function showAllDetails(sectionName) {
            // Clear active states from section headers and navigation items
            document.querySelectorAll('.nav-section-header').forEach(h => h.classList.remove('active'));
            document.querySelectorAll('.nav-item').forEach(item => item.classList.remove('active'));
            document.getElementById(sectionName + '-header').classList.add('active');

            currentSection = sectionName;
            currentItem = null;

            const contentTitle = document.getElementById('contentTitle');
            const contentSubtitle = document.getElementById('contentSubtitle');
            const contentDetails = document.getElementById('contentDetails');

            let html = '';
            let title = '';
            let subtitle = '';

            switch (sectionName) {
                case 'metadata':
                    title = 'Metadata';
                    subtitle = list(scanData.metadata).length + ' entities, ' + (summary.metadata_findings || 0) + ' findings';
                    html = generateAllMetadataDetails();
                    break;

                case 'rules':
                    title = 'Rules';
                    subtitle = list(scanData.rules).length + ' rules';
                    html = generateAllRulesDetails();
                    break;

                case 'pdfs':
                    title = 'PDF Files';
                    subtitle = list(scanData.pdf_files).length + ' files';
                    html = generateAllPDFDetails();
                    break;

                case 'skipped':
                    title = 'Skipped Files';
                    subtitle = (summary.files_skipped || 0) + ' files, ' + allSkips().length + ' skips';
                    html = generateAllSkippedDetails();
                    break;

                case 'warnings':
                    title = 'Warnings';
                    subtitle = list(scanData.warnings).length + ' warnings';
                    html = generateAllNoticeDetails(list(scanData.warnings), 'Warning', 'No warnings found.');
                    break;

                case 'errors':
                    title = 'Errors';
                    subtitle = list(scanData.errors).length + ' errors';
                    html = generateAllNoticeDetails(list(scanData.errors), 'Error', 'No errors found.');
                    break;
            }

            contentTitle.textContent = title;
            contentSubtitle.textContent = subtitle;
            contentDetails.innerHTML = html;
        }

        // Initialize page
        document.addEventListener('DOMContentLoaded', function() {
            populateStats();
            populateNavigation();

            // Setup filter
            document.getElementById('filterBox').addEventListener('input', filterContent);

            // Nav item clicks: delegated so no data value lands in an inline handler
            document.querySelector('.navigation').addEventListener('click', function(event) {
                const item = event.target.closest('.nav-item');
                if (!item || !item.dataset.section) return;
                selectNavItem(item.dataset.section, item.dataset.id);
            });
        });

        // Populate statistics from the summary
        function populateStats() {
            const stats = [
                { label: 'Files', value: summary.files || 0, class: 'scanned' },
                { label: 'Files with findings', value: summary.files_with_findings || 0, class: 'issues' },
                { label: 'File findings', value: summary.file_findings || 0, class: 'issues' },
                { label: 'Repository findings', value: summary.repository_findings || 0, class: 'issues' },
                { label: 'Metadata findings', value: summary.metadata_findings || 0, class: 'issues' },
                { label: 'Skipped files', value: summary.files_skipped || 0, class: 'skipped' },
                { label: 'Warnings', value: list(scanData.warnings).length, class: 'warnings' },
                { label: 'Errors', value: list(scanData.errors).length, class: 'errors' }
            ];

            const statsBar = document.getElementById('statsBar');
            statsBar.innerHTML = stats.map(stat =>
                '<div class="stat-item">' +
                    '<span class="stat-number ' + stat.class + '">' + stat.value + '</span>' +
                    '<span>' + stat.label + '</span>' +
                '</div>'
            ).join('');
        }

        // Populate navigation
        function populateNavigation() {
            populateFilesNav();
            populateChecksNav();
            document.getElementById('metadata-count').textContent = list(scanData.metadata).length;
            document.getElementById('rules-count').textContent = list(scanData.rules).length;
            document.getElementById('pdfs-count').textContent = list(scanData.pdf_files).length;
            document.getElementById('skipped-count').textContent = summary.files_skipped || 0;
            document.getElementById('warnings-count').textContent = list(scanData.warnings).length;
            document.getElementById('errors-count').textContent = list(scanData.errors).length;
        }

        // One nav item; id is an index or 'repository', never a name
        function navItem(section, id, title, findings, skipped) {
            let subtitle = findings + ' findings';
            if (skipped > 0) {
                subtitle += ', ' + skipped + ' skipped';
            }
            return '<div class="nav-item" data-section="' + section + '" data-id="' + escapeHtml(String(id)) + '">' +
                '<div class="nav-item-title">' + escapeHtml(title) + '</div>' +
                '<div class="nav-item-subtitle">' + subtitle + '</div>' +
                '</div>';
        }

        // Populate files navigation: the repository, then each file by index
        function populateFilesNav() {
            let html = navItem('files', 'repository', 'Repository', list(repository.findings).length, list(repository.skipped).length);
            files.forEach((file, index) => {
                html += navItem('files', index, fileLabel(file), list(file.findings).length, list(file.skipped).length);
            });
            document.getElementById('files-count').textContent = files.length;
            document.getElementById('files-content').innerHTML = html;
        }

        // Populate checks navigation
        function populateChecksNav() {
            const checks = list(scanData.checks);
            let html = '';
            checks.forEach((check, index) => {
                html += navItem('checks', index, check.check, check.findings, 0);
            });
            if (checks.length === 0) {
                html = '<div class="nav-item">No checks found</div>';
            }
            document.getElementById('checks-count').textContent = checks.length;
            document.getElementById('checks-content').innerHTML = html;
        }

        // Generate detail content functions
        function generateFindingDetails(header, finding) {
            let html = '<div class="detail-item">';
            html += '<div class="detail-header">' + escapeHtml(header) + '</div>';
            if (list(finding.rules).length > 0) {
                html += '<div class="detail-path">' + escapeHtml('Rules: ' + finding.rules.join(', ')) + '</div>';
            }
            html += '<div class="detail-content">' + escapeHtml(finding.message) + '</div>';
            list(finding.rules).forEach(rule => {
                if (ruleMessages.has(rule)) {
                    html += '<div class="detail-path">' + escapeHtml(rule + ': ' + ruleMessages.get(rule)) + '</div>';
                }
            });
            html += '</div>';
            return html;
        }

        function generateSkipDetails(header, skip) {
            let html = '<div class="detail-item">';
            html += '<div class="detail-header">' + escapeHtml(header) + '</div>';
            html += '<div class="detail-content"><strong>Check:</strong> ' + escapeHtml(skip.check) + '</div>';
            html += '<div class="detail-content"><strong>Reason:</strong> ' + escapeHtml(skip.reason) + '</div>';
            html += '</div>';
            return html;
        }

        function generateFindingsAndSkips(subject) {
            let html = '';
            list(subject.findings).forEach(finding => {
                html += generateFindingDetails(finding.check, finding);
            });
            list(subject.skipped).forEach(skip => {
                html += generateSkipDetails('Skipped', skip);
            });
            if (html === '') {
                html = '<div class="detail-item"><div class="detail-content">No findings.</div></div>';
            }
            return html;
        }

        function generateFileDetails(file) {
            let html = '<div class="detail-item">';
            html += '<div class="detail-header">File</div>';
            html += '<div class="detail-content"><strong>Name:</strong> ' + escapeHtml(file.name) + '</div>';
            html += '<div class="detail-content"><strong>Path:</strong> ' + escapeHtml(file.path) + '</div>';
            if (file.archive) {
                html += '<div class="detail-content"><strong>Archive:</strong> ' + escapeHtml(file.archive) + '</div>';
            }
            html += '</div>';
            return html + generateFindingsAndSkips(file);
        }

        function generateCheckDetails(check) {
            let html = '';
            allFindings().forEach(entry => {
                if (entry.finding.check === check.check) {
                    html += generateFindingDetails(entry.label, entry.finding);
                }
            });
            if (html === '') {
                html = '<div class="detail-item"><div class="detail-content">No findings for this check.</div></div>';
            }
            return html;
        }

        // Generate all details functions for simple sections
        function generateAllPDFDetails() {
            let html = '';
            list(scanData.pdf_files).forEach((file, index) => {
                html += '<div class="detail-item">';
                html += '<div class="detail-header">PDF File ' + (index + 1) + '</div>';
                html += '<div class="detail-content">' + escapeHtml(fileLabel(file)) + '</div>';
                html += '</div>';
            });
            if (html === '') {
                html = '<div class="detail-item"><div class="detail-content">No PDF files found.</div></div>';
            }
            return html;
        }

        function generateAllSkippedDetails() {
            let html = '';
            allSkips().forEach(entry => {
                html += generateSkipDetails(entry.label, entry.skip);
            });
            if (html === '') {
                html = '<div class="detail-item"><div class="detail-content">No skipped files found.</div></div>';
            }
            return html;
        }

        function generateAllNoticeDetails(notices, kind, none) {
            let html = '';
            notices.forEach((notice, index) => {
                html += '<div class="detail-item">';
                html += '<div class="detail-header">' + kind + ' ' + (index + 1) + '</div>';
                html += '<div class="detail-path">' + escapeHtml(notice.timestamp) + '</div>';
                const label = noticeLabel(notice);
                if (label) {
                    html += '<div class="detail-content"><strong>File:</strong> ' + escapeHtml(label) + '</div>';
                }
                html += '<div class="detail-content">' + escapeHtml(notice.message) + '</div>';
                html += '</div>';
            });
            if (html === '') {
                html = '<div class="detail-item"><div class="detail-content">' + none + '</div></div>';
            }
            return html;
        }

        // Metadata section
        function generateAllMetadataDetails() {
            let html = '';
            list(scanData.metadata).forEach(ent => {
                html += '<div class="detail-item">';
                html += '<div class="detail-header">' + escapeHtml(ent.kind + ': ' + ent.name) + '</div>';
                const findings = list(ent.findings);
                findings.forEach(finding => {
                    html += '<div class="detail-content"><strong>' + escapeHtml(finding.check) + ':</strong> ' + escapeHtml(finding.message) + '</div>';
                });
                if (findings.length === 0) {
                    html += '<div class="detail-content">No findings.</div>';
                }
                html += '</div>';
            });
            if (html === '') {
                html = '<div class="detail-item"><div class="detail-content">No metadata findings.</div></div>';
            }
            return html;
        }

        // Rules section: each rule with the findings that name it
        function generateAllRulesDetails() {
            const findings = allFindings();
            let html = '';
            list(scanData.rules).forEach(rule => {
                html += '<div class="detail-item">';
                html += '<div class="detail-header">' + escapeHtml(rule.rule) + '</div>';
                html += '<div class="detail-path">' + escapeHtml(rule.check) + '</div>';
                if (rule.message) {
                    html += '<div class="detail-content">' + escapeHtml(rule.message) + '</div>';
                }
                html += '<div class="detail-content">' + rule.findings + ' findings</div>';
                findings.forEach(entry => {
                    if (list(entry.finding.rules).includes(rule.rule)) {
                        html += '<div class="detail-content"><strong>' + escapeHtml(entry.label) + ':</strong> ' + escapeHtml(entry.finding.message) + '</div>';
                    }
                });
                html += '</div>';
            });
            if (html === '') {
                html = '<div class="detail-item"><div class="detail-content">No rule findings.</div></div>';
            }
            return html;
        }

        // Utility function to escape HTML: safe for element text and quoted attributes; not for inline event handlers or JS strings
        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        }
    </script>
</body>
</html>`
