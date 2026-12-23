"""Expand the six seed records into a balanced synthetic benchmark."""
import json
from pathlib import Path
from collections import Counter

PATH = Path(__file__).resolve().parent / 'datasets' / 'email_dataset.json'
# Each scenario: subject, body, sender, optional attachment filename and MIME.
GROUPS = {
('phishing','credential_harvesting'): [
'Payroll portal|Confirm your salary details by entering your password at https://payroll.example/login.',
'Mailbox quota|Your mailbox is full. Submit your email credentials at https://mailbox.example/form.',
'Benefits enrollment|Provide your employee sign-in details to complete enrollment.',
'Cloud storage|Your shared folder requires authentication at https://storage-check.example/access.',
'Bank verification|Please verify your account and supply your bank details.',
'Account recovery|Reply with your current password to restore access.',
'Shared document|Enter your company credentials to view the document.',
'Security review|Send your one-time authentication code to our support team.',
'Student portal|Complete the sign-in form at https://student-access.example/form.' ],
('phishing','urgency_social_engineering'): [
'Executive request|Buy gift cards immediately and send me the codes.',
'Overdue invoice|Urgent! Transfer the outstanding amount to our replacement bank account.',
'Family emergency|I lost my phone. Please send money to this new account.',
'Prize notification|Act now to pay the processing fee for your prize.',
'Delivery issue|Pay a small redelivery fee before tonight.',
'Confidential request|Keep this between us and purchase vouchers for the client.',
'Job offer|Send the refundable recruitment deposit to reserve your position.',
'Charity appeal|Limited time to contribute to this fabricated relief fund.',
'Vendor update|Use the new payment beneficiary for tomorrow’s invoice.',
'IT support|Install the remote support utility requested by our technician.' ],
('phishing','suspicious_url'): [
'Payment review|Visit http://payment-review.example/verify.',
'Document share|Open https://192.0.2.10/document.',
'Account notice|Visit https://account-check.example:8443/login.',
'Refund|Complete your refund at http://refund-form.example/account.',
'File access|Open https://files-review.example/%2561ccess.',
'Invoice|Review https://billing.example@payment-review.example/invoice.',
'Photo album|View https://album-share.example/gallery.',
'Conference invite|Register at https://conference-access.example/register.',
'Subscription|Update your payment at https://subscription-check.example/update.',
'Parcel tracking|Track your parcel at http://parcel-check.example/track.' ],
('phishing','sender_impersonation'): [
'Payment notice|Review your payment details.|support@paypa1.example',
'Cloud alert|Your files require review.|help@micros0ft.example',
'Order notice|Confirm the delivery address.|orders@amaz0n.example',
'Device notice|Review your device registration.|support@app1e.example',
'Streaming notice|Your subscription needs attention.|billing@netfl1x.example',
'Profile notice|Confirm your profile details.|help@faceb00k.example',
'Photo notice|Review your shared photos.|team@instagrarn.example',
'Mail notice|Please review your mailbox.|support@g00gle.example',
'Bank notice|Confirm the beneficiary change.|service@hdfcbank-alert.example' ],
('phishing','suspicious_attachment'): [
'Invoice|Review the invoice.|billing@example.com|invoice.exe|application/octet-stream',
'Payroll|Open the payroll document.|hr@example.com|payroll.xlsm|application/octet-stream',
'Contract|Review the contract.|legal@example.com|contract.docx.js|application/octet-stream',
'Delivery|Open the delivery details.|dispatch@example.com|delivery.lnk|application/octet-stream',
'Payment|Review the payment slip.|billing@example.com|payment.pdf|application/x-msdownload',
'Photos|Open the shared archive.|photos@example.com|photos.zip|application/zip',
'Update|Run the supplied update.|it@example.com|update.msi|application/octet-stream',
'Notice|Read the attached notice.|office@example.com|notice.txt.scr|application/octet-stream',
'Presentation|Review the presentation.|events@example.com|slides.pptm|application/octet-stream' ],
('legitimate','personal_communication'): [
'Dinner|Dinner is ready at seven.', 'Birthday|Happy birthday! Have a wonderful day.', 'Travel|I reached home safely.', 'Books|Can I borrow your novel?', 'Sports|Are you joining our game tomorrow?', 'Family|Please call when you are free.', 'Reminder|Urgent! Bring the house keys.', 'Photos|I enjoyed our holiday photos.', 'Plans|Let us meet at the park.' ],
('legitimate','workplace_communication'): [
'Meeting|The team meeting is moved to Friday.', 'Incident|Urgent! The office printer is not working.', 'Schedule|Please review the weekly schedule.', 'Training|Complete the safety training next week.', 'Security|Never share your password with anyone.', 'Leave|Your leave request has been approved.', 'Project|The project milestone is complete.', 'Budget|Please review the budget figures.', 'Support|Act now to evacuate during the scheduled drill.' ],
('legitimate','account_notification'): [
'Sign-in|A sign-in was recorded on your registered device.', 'Password notice|Your password was changed. Contact support through your usual channel if unexpected.', 'Security tip|Never enter your password on unfamiliar websites.', 'Statement|Your monthly statement is available in the official app.', 'Profile|Your profile update was successful.', 'Maintenance|The service will be unavailable on Sunday.', 'Subscription|Your subscription renews next month.', 'Verification|Your account verification is complete.', 'Access|Your access request has been approved.', 'Alert|Urgent maintenance is scheduled. No action is required.' ],
('legitimate','transactional_email'): [
'Order|Your order has been dispatched.', 'Receipt|Thank you for your purchase.', 'Refund|Your refund has been processed.', 'Delivery|Your parcel will arrive tomorrow.', 'Booking|Your reservation is confirmed.', 'Invoice|Your invoice is available in your account.', 'Payment|We received your payment.', 'Offer|Limited time sale at our physical store.', 'Return|Your return request has been approved.', 'Ticket|Your event ticket is confirmed.' ],
('legitimate','legitimate_attachment'): [
'Agenda|Please review the agenda.|office@example.com|agenda.pdf|application/pdf',
'Notes|Here are the notes.|office@example.com|notes.txt|text/plain',
'Photo|Here is the team photo.|office@example.com|team.jpg|image/jpeg',
'Data|Here are the figures.|office@example.com|figures.csv|text/csv',
'Logo|Here is the logo.|office@example.com|logo.png|image/png',
'Archive|Here are the project documents.|office@example.com|documents.zip|application/zip',
'Budget|Here is the approved budget template.|office@example.com|budget.xlsm|application/octet-stream',
'Report|Here is the final report.|office@example.com|report.final.pdf|application/pdf',
'Readme|Here are the project instructions.|office@example.com|README|text/plain' ]
}

def main():
    seeds = json.loads(PATH.read_text(encoding='utf-8'))
    if len(seeds) != 6 or {x['id'] for x in seeds} != {'PH001','PH002','PH003','LG001','LG002','LG003'}:
        raise SystemExit('Expected original six seed records; no changes made.')
    data = list(seeds)
    counts = Counter(x['label'] for x in data)
    for (label, category), scenarios in GROUPS.items():
        for i, scenario in enumerate(scenarios):
            subject, body, *extra = scenario.split('|')
            sender = extra[0] if extra else 'notice@example.com'
            attachments = [{'filename':extra[1], 'content_type':extra[2]}] if len(extra)==3 else []
            counts[label] += 1
            prefix = 'PH' if label == 'phishing' else 'LG'
            data.append(dict(id=f'{prefix}{counts[label]:03d}', label=label, category=category, difficulty=('easy','medium','hard')[i%3], email_text=f'From: {sender}\nSubject: {subject}\n\n{body}', attachments=attachments, description=f'Synthetic {category.replace("_", " ")} scenario; intended label: {label}.'))
    distribution = Counter((x['label'],x['category']) for x in data)
    assert len(data)==100 and len({x['id'] for x in data})==100
    assert counts == {'phishing':50,'legitimate':50}
    assert len(distribution)==10 and set(distribution.values())=={10}, distribution
    PATH.write_text(json.dumps(data,indent=4,ensure_ascii=True)+'\n',encoding='utf-8')
    print('Total:',len(data),'Labels:',dict(counts))
    for key,count in sorted(distribution.items()): print(*key,count)

if __name__ == '__main__':
    main()
