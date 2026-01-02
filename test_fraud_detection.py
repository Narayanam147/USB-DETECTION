"""Test the fraud detection on real fraud APK samples"""
from mobile_app_analyzer import MobileAppAnalyzer
import os

def test_manifest(name, manifest_path):
    if not os.path.exists(manifest_path):
        print(f"File not found: {manifest_path}")
        return
    
    with open(manifest_path, 'rb') as f:
        data = f.read()
    
    analyzer = MobileAppAnalyzer()
    result = {
        'file_name': f'{name}.apk',
        'file_type': 'APK',
        'permissions': [],
        'permission_risks': [],
        'suspicious_findings': [],
        'risk_score': 0,
        'is_fraud_2026': False,
        'fraud_indicators': [],
        'recommendations': [],
        'package_info': {}
    }
    
    analyzer._analyze_android_manifest(data, result)
    
    print(f"\n{'='*60}")
    print(f"  FRAUD APK ANALYSIS: {name}")
    print(f"{'='*60}")
    print(f"Permissions found: {len(result['permissions'])}")
    print(f"Risk Score: {result['risk_score']}")
    print()
    
    if result['permission_risks']:
        print("DANGEROUS PERMISSIONS:")
        for r in result['permission_risks'][:10]:
            print(f"  [{r['severity']}] {r['permission'].split('.')[-1]}: {r['description']}")
    
    if result['suspicious_findings']:
        print("\nSUSPICIOUS FINDINGS:")
        for f in result['suspicious_findings'][:10]:
            print(f"  [{f['severity']}] {f['description']}")

# Test all fraud APKs
print("\n" + "="*70)
print("TESTING 2026 FRAUD APK DETECTION")
print("="*70)

test_manifest("Wedding Invitation", r"all fraud apk\wedding\resources\AndroidManifest.xml")
test_manifest("Bank of India", r"all fraud apk\bank of india\resources\AndroidManifest.xml")
test_manifest("PNB Pension", r"all fraud apk\PNB pension life certificate\resources\AndroidManifest.xml")
test_manifest("RTO e-Challan", r"all fraud apk\rto e challan\resources\AndroidManifest.xml")
test_manifest("Agriculture Ministry", r"all fraud apk\कृषि_एवं_किसान_कल्याण_मंत्रालय\resources\AndroidManifest.xml")

print("\n" + "="*70)
print("TEST COMPLETE")
print("="*70)
