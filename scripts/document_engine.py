#!/usr/bin/env python3
"""Typed blueprint rendering: no invented content, no filing approval."""
import argparse,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LABELS=dict(court='Суд',claimant='Истец',respondent='Ответчик',appellant='Заявитель',case_number='Дело №',party='Заявитель',opponent='Другая сторона',recipient='Адресат',sender='Отправитель',parties='Стороны',authority='Полномочия',facts='Обстоятельства',legal_basis='Правовое обоснование',relief='Просительная часть',attachments='Приложения',pretrial='Досудебный порядок',calculation='Расчет',challenged_act='Обжалуемый акт',errors='Ошибки суда',material_errors='Существенные нарушения',impact='Влияние на исход дела',procedural_history='Процессуальная история',responses='Возражения по доводам',questions='Запрашиваемые сведения',reply_address='Адрес ответа',deadline='Срок',terms='Условия',schedule='График',costs='Расходы',consequences='Последствия',scope='Предмет',risks='Риски',alternatives='Альтернативы',recommendations='Рекомендации',question='Вопрос',analysis='Анализ',counterarguments='Контраргументы',proposed_outcome='Предлагаемый вывод',clauses='Спорные условия',assumptions='Исходные допущения',payment='Оплата',liability='Ответственность',termination='Прекращение',disputes='Споры',signatures='Подписи сторон (поля для заполнения)',evidence='Истребуемое доказательство',relevance='Значение доказательства',access_barriers='Причины невозможности самостоятельного получения')
HEADER={'court','claimant','respondent','appellant','case_number','party','opponent','recipient','sender','parties','authority','challenged_act'}
def catalog():return json.loads((ROOT/'assets/templates.json').read_text(encoding='utf-8'))
def render(record):
    t=catalog().get(record['template']);fields=record['fields'];issues=[]
    if t is None or not isinstance(fields,dict):raise ValueError('unknown template or invalid fields')
    if set(fields)-set(t['fields']):raise ValueError('unexpected fields')
    blocks=[]
    for key in t['fields']:
        value=fields.get(key)
        if not isinstance(value,str) or not value.strip() or re.search(r'\[\s*(?:УТОЧНИТЬ|TODO|TBD|ВСТАВИТЬ)|\{\{',value,re.I):issues.append(key);value=value if isinstance(value,str) and value.strip() else '[УТОЧНИТЬ]'
        blocks.append({'key':key,'label':LABELS.get(key,key),'text':value.strip(),'header':key in HEADER})
    return {'title':t['title'],'blocks':blocks,'missing_or_placeholder':issues,'status':'REVIEW_REQUIRED' if issues else 'STRUCTURAL_PASS_REQUIRES_SUBSTANTIVE_REVIEW'}
def markdown(result):
    return '# '+result['title']+'\n\n'+'\n\n'.join('## '+b['label']+'\n'+b['text'] for b in result['blocks'])+'\n'
def docx(result,path):
    from docx import Document
    from docx.shared import Pt,Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    d=Document();s=d.sections[0];s.top_margin=s.bottom_margin=Cm(2);s.left_margin=Cm(3);s.right_margin=Cm(1.5)
    n=d.styles['Normal'];n.font.name='Times New Roman';n.font.size=Pt(12);n.paragraph_format.space_after=Pt(6);n.paragraph_format.line_spacing=1.15
    d.core_properties.author='';d.core_properties.last_modified_by='';d.core_properties.title=result['title'];d.core_properties.comments=''
    for b in result['blocks']:
        if b['header']:
            p=d.add_paragraph(b['label']+': '+b['text']);p.alignment=WD_ALIGN_PARAGRAPH.RIGHT
    p=d.add_paragraph();p.alignment=WD_ALIGN_PARAGRAPH.CENTER;p.add_run(result['title']).bold=True
    for b in result['blocks']:
        if b['header']:continue
        p=d.add_paragraph();p.add_run(b['label']).bold=True;p.paragraph_format.keep_with_next=True
        for line in b['text'].splitlines():d.add_paragraph(line)
    d.save(path)
def main():
    p=argparse.ArgumentParser();p.add_argument('input');p.add_argument('output');a=p.parse_args();v=render(json.loads(Path(a.input).read_text(encoding='utf-8')));o=Path(a.output)
    if o.suffix=='.docx':docx(v,o)
    elif o.suffix=='.md':o.write_text(markdown(v),encoding='utf-8')
    else:raise ValueError('output must be docx or md')
    print(json.dumps({k:v[k] for k in ('status','missing_or_placeholder')},ensure_ascii=False))
if __name__=='__main__':main()
