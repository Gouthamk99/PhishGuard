from analyzer import analyze_email

test_cases = [
    {
        "name": "Normal Email",
        "email": "Hello, our meeting is tomorrow.",
        "expected_score": 0,
        "expected_risk": "Low Risk"
    },
    {
        "name": "Urgency Detection",
        "email": "Urgent! Act now!",
        "expected_score": 20,
        "expected_risk": "Low Risk"
    },
    {
        "name": "Credential Detection",
        "email": "Enter your password and bank details.",
        "expected_score": 30,
        "expected_risk": "Medium Risk"
    },
    {
        "name": "Suspicious URL",
        "email": "Visit http://example.com/login",
        "expected_score": 20,
        "expected_risk": "Low Risk"
    },
    {
        "name": "High Risk Phishing Email",
        "email": "Urgent! Act now! Enter your password at http://example.com/login and https://bit.ly/test",
        "expected_score": 75,
        "expected_risk": "High Risk"
    },
    {
        "name": "Malformed URL",
        "email": "Visit https://",
        "expected_score": 20,
        "expected_risk": "Low Risk"
    }
]

for test in test_cases:

    result = analyze_email(test["email"])

    assert result["risk_score"] == test["expected_score"], (
        f'{test["name"]}: Incorrect risk score'
    )

    assert result["risk_level"] == test["expected_risk"], (
        f'{test["name"]}: Incorrect risk level'
    )

    print(f'PASS: {test["name"]}')

print("\nAll integration tests passed!")