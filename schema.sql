PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS diseases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    category TEXT,
    description TEXT,
    transmission TEXT
);

CREATE TABLE IF NOT EXISTS locations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    country TEXT NOT NULL,
    region TEXT NOT NULL,
    latitude REAL,
    longitude REAL,
    UNIQUE(country, region)
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    disease_id INTEGER NOT NULL,
    location_id INTEGER NOT NULL,
    cases INTEGER NOT NULL CHECK(cases >= 0),
    report_date TEXT NOT NULL,
    source TEXT NOT NULL,
    notes TEXT DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(disease_id) REFERENCES diseases(id),
    FOREIGN KEY(location_id) REFERENCES locations(id)
);

CREATE INDEX IF NOT EXISTS idx_reports_date ON reports(report_date);
CREATE INDEX IF NOT EXISTS idx_reports_disease ON reports(disease_id);
CREATE INDEX IF NOT EXISTS idx_reports_location ON reports(location_id);

INSERT OR IGNORE INTO diseases
(name, category, description, transmission)
VALUES
('COVID-19', 'Viral', 'Respiratory illness caused by SARS-CoV-2.', 'Respiratory particles'),
('Influenza', 'Viral', 'Seasonal respiratory infection.', 'Respiratory particles'),
('Dengue', 'Viral', 'Mosquito-borne viral disease.', 'Infected Aedes mosquitoes'),
('Malaria', 'Parasitic', 'Parasitic disease transmitted by mosquitoes.', 'Infected Anopheles mosquitoes'),
('Cholera', 'Bacterial', 'Acute diarrhoeal infection.', 'Contaminated food or water'),
('Measles', 'Viral', 'Highly contagious viral infection.', 'Airborne transmission'),
('Tuberculosis', 'Bacterial', 'Infectious disease that commonly affects the lungs.', 'Airborne transmission'),
('Mpox', 'Viral', 'Viral disease that can cause a rash and other symptoms.', 'Close contact');

INSERT OR IGNORE INTO locations
(country, region, latitude, longitude)
VALUES
('Nepal', 'Kathmandu', 27.7172, 85.3240),
('India', 'New Delhi', 28.6139, 77.2090),
('United States', 'New York', 40.7128, -74.0060),
('United Kingdom', 'London', 51.5072, -0.1276),
('Brazil', 'Sao Paulo', -23.5505, -46.6333),
('Japan', 'Tokyo', 35.6762, 139.6503),
('Australia', 'Sydney', -33.8688, 151.2093),
('Kenya', 'Nairobi', -1.2921, 36.8219),
('South Africa', 'Johannesburg', -26.2041, 28.0473),
('France', 'Paris', 48.8566, 2.3522);