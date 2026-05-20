# FAA Application

Professional PHP application structure with modern organization.

## Project Structure

```
faa/
├── assets/          # Static assets (images, icons, fonts, uploads)
├── config/          # Configuration files
├── css/             # Stylesheets (components, layouts, themes)
├── footer/          # Footer component
├── header/          # Header component
├── js/              # JavaScript files (components, utils, api)
├── main/            # Main application pages
├── network/         # Network/API related files
├── php/             # PHP backend code
│   ├── api/         # API endpoints
│   ├── classes/     # PHP classes
│   ├── controllers/ # Controllers
│   ├── includes/    # Include files
│   └── models/      # Data models
├── sidebar/         # Sidebar component
├── theme/           # Theme files (default, dark)
└── utils/           # Utility files
```

## Setup

1. Configure database settings in `config/config.php`
2. Ensure PHP 7.4+ is installed
3. Set proper permissions for `assets/uploads/`
4. Configure your web server to point to this directory

## Features

- Professional folder structure
- Security headers and .htaccess configuration
- Database connection class
- CSRF protection
- Theme support (default/dark)
- API endpoint structure
- Component-based architecture

## Development

- PHP files are organized in the `php/` directory
- Frontend components in `header/`, `footer/`, `sidebar/`
- Styles in `css/` with component and layout separation
- JavaScript modules in `js/` with API client
- Network/API endpoints in `network/api/`
