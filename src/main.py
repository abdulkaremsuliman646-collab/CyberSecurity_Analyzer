import argparse
from url_utils import normalize_url
from risk_analyzer import analyze_url_full
from ml_model import (
    prepare_dataset,
    train_random_forest,
    evaluate_model,
    get_top_features,
    save_model,
    load_model,
    evaluate_with_threshold
)
from report_generator import scan_urls_from_file, save_json_report, save_csv_report


def run_preprocessing_pipeline():
    print("\n--- Running Dataset Preprocessing Pipeline ---")
    X_train, X_test, y_train, y_test = prepare_dataset()
    print(f"Training Samples: {X_train.shape[0]} | Features: {X_train.shape[1]}")
    print(f"Testing Samples : {X_test.shape[0]} | Features: {X_test.shape[1]}")
    print("Dataset preprocessing verified successfully.")


def run_live_url_scanner(url=None):
    print("\n--- Live URL & SSL Security Scanner ---")
    if not url:
        url = input("Enter a URL to scan (e.g., https://www.google.com): ").strip()
    url = normalize_url(url)
    if not url:
        print("Error: URL cannot be empty.")
        return

    report = analyze_url_full(url)
    ssl_info = report["ssl_report"]
    net_info = report["network_intel"]
    risk = report["risk_assessment"]

    print(f"\nTarget URL    : {report['url']}")
    print(f"Hostname      : {report['url_features']['hostname']}")
    print(f"Valid SSL     : {ssl_info['valid_ssl']}")
    print(f"Issuer        : {ssl_info['issuer']}")
    print(f"Days Left     : {ssl_info['days_left']}")
    print(f"Valid DNS     : {net_info['has_valid_dns']}")
    print(f"Domain Age    : {net_info['domain_age_days']} days")
    print(f"Redirects     : {net_info['redirect_count']}")
    print(f"Risk Score    : {risk['score']}/100")
    print(f"Verdict       : {risk['risk_level']}")
    for reason in risk["reasons"]:
        print(f"  - {reason}")


def run_ml_training_pipeline():
    print("\n--- Training & Evaluating Random Forest Model ---")
    X_train, X_test, y_train, y_test = prepare_dataset()
    model = train_random_forest(X_train, y_train)
    metrics = evaluate_model(model, X_test, y_test)

    print(f"Accuracy  : {metrics['accuracy'] * 100:.2f}%")
    print(f"Precision : {metrics['precision'] * 100:.2f}%")
    print(f"Recall    : {metrics['recall'] * 100:.2f}%")
    print(f"F1-Score  : {metrics['f1_score'] * 100:.2f}%")

    print("\nTop 10 Most Important Features:")
    print(get_top_features(model, X_train.columns, top_n=10).to_string(index=False))

    saved_path = save_model(model)
    print(f"\nModel saved to: {saved_path}")


def run_batch_scanner(filepath=None):
    print("\n--- Batch URL Scanner & Report Exporter ---")
    if not filepath:
        filepath = input("Enter path to URL list file (default: urls.txt): ").strip() or "urls.txt"
    try:
        results = scan_urls_from_file(filepath)
        if not results:
            print("No valid URLs found in the file.")
            return
        json_path = save_json_report(results)
        csv_path = save_csv_report(results)
        print(f"Scanned {len(results)} URLs successfully.")
        print(f"JSON Report saved to: {json_path}")
        print(f"CSV Report saved to : {csv_path}")
    except FileNotFoundError as e:
        print(f"Error: {e}")


def run_saved_model_inference():
    print("\n--- Running Saved ML Model Inference (Threshold: 0.40) ---")
    try:
        model = load_model()
        _, X_test, _, y_test = prepare_dataset()
        results = evaluate_with_threshold(model, X_test, y_test, threshold=0.40)

        print(f"Decision Threshold       : {results['threshold']}")
        print(f"Accuracy                 : {results['accuracy'] * 100:.2f}%")
        print(f"Precision                : {results['precision'] * 100:.2f}%")
        print(f"Recall (Detection Rate)  : {results['recall'] * 100:.2f}%")
        print(f"F1-Score                 : {results['f1_score'] * 100:.2f}%")
        print(f"Missed Phishing (FN)     : {results['missed_phishing']}")
        print(f"False Alarms (FP)        : {results['false_alarms']}")
        print(f"Total Flagged Phishing   : {results['total_predicted_phishing']}")
    except FileNotFoundError as e:
        print(f"Error: {e}")


def interactive_menu():
    while True:
        print("\n" + "=" * 50)
        print("      CyberSecurity Analyzer - Main Menu")
        print("=" * 50)
        print("1. Run Dataset Preprocessing Pipeline")
        print("2. Scan a Live URL (SSL + URL Features + Risk Score)")
        print("3. Train, Evaluate & Save ML Model (Random Forest)")
        print("4. Batch Scan URLs from File (Export JSON & CSV)")
        print("5. Run Saved ML Model Inference (Threshold 0.40)")
        print("6. Exit")

        choice = input("Select an option (1/2/3/4/5/6): ").strip()
        if choice == "1":
            run_preprocessing_pipeline()
        elif choice == "2":
            run_live_url_scanner()
        elif choice == "3":
            run_ml_training_pipeline()
        elif choice == "4":
            run_batch_scanner()
        elif choice == "5":
            run_saved_model_inference()
        elif choice == "6":
            print("Exiting CyberSecurity Analyzer. Stay safe!")
            break
        else:
            print("Invalid choice. Please enter 1, 2, 3, 4, 5, or 6.")


def main():
    parser = argparse.ArgumentParser(
        description="Phishing URL Detection & SSL Security Analyzer CLI"
    )
    parser.add_argument("--url", type=str, help="Scan a single live URL directly")
    parser.add_argument("--batch", type=str, help="Batch scan URLs from a text file (e.g., urls.txt)")
    parser.add_argument("--infer", action="store_true", help="Run saved ML model inference with 0.40 threshold")

    args = parser.parse_args()

    if args.url:
        run_live_url_scanner(args.url)
    elif args.batch:
        run_batch_scanner(args.batch)
    elif args.infer:
        run_saved_model_inference()
    else:
        interactive_menu()


if __name__ == "__main__":
    main()